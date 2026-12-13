package remotebroker

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"agbox/internal/remotepolicy"
	"agbox/internal/remoteproto"
)

type activeStreamJob struct {
	reqID    string
	slotID   string
	sandbox  string
	preview  string
	cancel   context.CancelFunc
	outRed   *remoteproto.StreamRedactor
	errRed   *remoteproto.StreamRedactor
	exitCh   chan remoteproto.ExecExitPayload
	mu       sync.Mutex
	outSeq   uint64
	errSeq   uint64
	finished bool
}

func (b *Broker) sendBridgeStreamMsg(msg remoteproto.BridgeMessage) {
	if err := b.writeBridgeMessage(msg); err != nil && !errors.Is(err, net.ErrClosed) {
		b.errf("[agbox-review] WARN: failed to send stream message %q: %v\n", msg.Op, err)
	}
}

func (b *Broker) remoteSupportsStream() bool {
	b.remoteMu.Lock()
	caps := b.remoteHello.Capabilities
	paired := b.paired
	b.remoteMu.Unlock()
	return paired && slices.Contains(caps, remoteproto.CapabilityStreamExec)
}

func (b *Broker) startStreamingExec(
	parentCtx context.Context,
	item *queuedRequest,
	staged remoteproto.ExecRequest,
	pol *remotepolicy.Policy,
	remoteID string,
	dec remotepolicy.Decision,
) {
	staged.Stream = true
	if dec.MaxStreamStdinBytes > 0 {
		staged.MaxStreamStdinBytes = dec.MaxStreamStdinBytes
	}
	if dec.MaxStreamOutputBytes > 0 {
		staged.MaxStreamOutputBytes = dec.MaxStreamOutputBytes
	}

	var red *remoteproto.Redactor
	if pol != nil {
		if r, err := remoteproto.NewRedactor(pol.AutoRedact.AutoRedactEnabled(), append(append([]string(nil), pol.AutoRedact.ExtraPatterns...), b.cfg.ExtraRedactPatterns...)); err == nil {
			red = r
		}
	}

	jobCtx, cancel := context.WithCancel(parentCtx)
	job := &activeStreamJob{
		reqID:   staged.ReqID,
		slotID:  item.slotID,
		sandbox: item.sandbox,
		preview: remoteproto.FormatShellPreview(staged.Executable, staged.Args),
		cancel:  cancel,
		outRed:  remoteproto.NewStreamRedactor(red),
		errRed:  remoteproto.NewStreamRedactor(red),
		exitCh:  make(chan remoteproto.ExecExitPayload, 1),
	}

	b.streamMu.Lock()
	if b.activeStream != nil {
		b.streamMu.Unlock()
		cancel()
		b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(staged.ReqID, "another streaming command is already running"))
		return
	}
	b.activeStream = job
	b.streamMu.Unlock()

	// Send streaming exec request to remote daemon before exposing stream/<slotID>.in to the guest
	// so stdin chunks cannot arrive at the daemon before activeStdinCh is allocated.
	if err := b.writeRemoteFrame(remoteproto.FrameExecReq, staged); err != nil {
		b.clearActiveStream(job)
		cancel()
		b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(staged.ReqID, ""))
		return
	}

	// Notify guest FUSE bridge to expose stream/<slotID>.{in,out}.
	if err := b.writeBridgeMessage(remoteproto.BridgeMessage{
		Op:     "stream_start",
		SlotID: item.slotID,
		Stream: true,
	}); err != nil {
		// Ignore cancel write error because the bridge connection already failed.
		_ = b.writeRemoteFrame(remoteproto.FrameCancel, remoteproto.CancelPayload{ReqID: staged.ReqID})
		b.clearActiveStream(job)
		cancel()
		return
	}

	c := b.palette
	b.queueLog(fmt.Sprintf("%s Started streaming command [%s]: %s (press [k] when idle to cancel).",
		c.BoldCyan("[agbox-review]"), c.Bold(staged.ReqID), job.preview))
	b.signalWake()

	// Monitor stream completion and idle redactor flushes asynchronously so TTY actor stays free.
	go func() {
		defer b.clearActiveStream(job)
		defer cancel()

		flushTicker := time.NewTicker(50 * time.Millisecond)
		defer flushTicker.Stop()

		for {
			select {
			case <-jobCtx.Done():
				// Ignore cancel frame error because the remote reader handles socket disconnect.
				_ = b.writeRemoteFrame(remoteproto.FrameCancel, remoteproto.CancelPayload{ReqID: staged.ReqID})
				b.finishStreamJob(job, remoteproto.ExecExitPayload{
					ReqID:    staged.ReqID,
					Status:   remoteproto.StatusDenied,
					ExitCode: remoteproto.DenyExitCode,
				}, remoteID)
				return

			case <-flushTicker.C:
				b.flushStreamRedactors(job, false)

			case ep := <-job.exitCh:
				b.flushStreamRedactors(job, true)
				ep.RedactedCount = job.outRed.RedactedCount() + job.errRed.RedactedCount()
				b.finishStreamJob(job, ep, remoteID)
				return
			}
		}
	}()
}

func (b *Broker) flushStreamRedactors(job *activeStreamJob, eof bool) {
	job.mu.Lock()
	if job.finished {
		job.mu.Unlock()
		return
	}
	var outBytes, errBytes []byte
	if eof {
		outBytes = job.outRed.Close()
		errBytes = job.errRed.Close()
	} else {
		outBytes = job.outRed.FlushIdle()
		errBytes = job.errRed.FlushIdle()
	}
	var outSeq, errSeq uint64
	if len(outBytes) > 0 {
		job.outSeq++
		outSeq = job.outSeq
	}
	if len(errBytes) > 0 {
		job.errSeq++
		errSeq = job.errSeq
	}
	job.mu.Unlock()

	if len(outBytes) > 0 {
		b.sendBridgeStreamMsg(remoteproto.BridgeMessage{
			Op:     "stream_stdout",
			SlotID: job.slotID,
			Chunk: &remoteproto.StreamChunkPayload{
				ReqID:   job.reqID,
				Seq:     outSeq,
				DataB64: base64.StdEncoding.EncodeToString(outBytes),
			},
		})
	}
	if len(errBytes) > 0 {
		b.sendBridgeStreamMsg(remoteproto.BridgeMessage{
			Op:     "stream_stderr",
			SlotID: job.slotID,
			Chunk: &remoteproto.StreamChunkPayload{
				ReqID:   job.reqID,
				Seq:     errSeq,
				DataB64: base64.StdEncoding.EncodeToString(errBytes),
			},
		})
	}
}

func (b *Broker) finishStreamJob(job *activeStreamJob, ep remoteproto.ExecExitPayload, remoteID string) {
	job.mu.Lock()
	if job.finished {
		job.mu.Unlock()
		return
	}
	job.finished = true
	job.mu.Unlock()

	b.sendBridgeStreamMsg(remoteproto.BridgeMessage{
		Op:     "stream_exit",
		SlotID: job.slotID,
		Exit:   &ep,
	})
	b.logAudit(AuditEntry{
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		OperatorEvent: "exec_stream_complete",
		Sandbox:       job.sandbox,
		RemoteID:      remoteID,
		ReqID:         job.reqID,
		Status:        ep.Status,
		ExitCode:      ep.ExitCode,
		DurationMS:    ep.DurationMS,
		RedactedCount: ep.RedactedCount,
	})
	c := b.palette
	exitTag := fmt.Sprintf("exit=%d", ep.ExitCode)
	if ep.Status == remoteproto.StatusCompleted && ep.ExitCode == 0 {
		exitTag = c.BoldGreen(exitTag)
	} else {
		exitTag = c.BoldRed(exitTag)
	}
	b.queueLog(fmt.Sprintf("%s Streaming command [%s] finished (status=%s, %s, %dms).",
		c.BoldCyan("[agbox-review]"), c.Bold(job.reqID), ep.Status, exitTag, ep.DurationMS))
	b.signalWake()
}

func (b *Broker) clearActiveStream(job *activeStreamJob) {
	b.streamMu.Lock()
	if b.activeStream == job {
		b.activeStream = nil
	}
	b.streamMu.Unlock()
}

func (b *Broker) handleRemoteStreamChunk(isStderr bool, chunk remoteproto.StreamChunkPayload) {
	b.streamMu.Lock()
	job := b.activeStream
	b.streamMu.Unlock()
	if job == nil || job.reqID != chunk.ReqID {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(chunk.DataB64)
	if err != nil || len(raw) == 0 {
		return
	}

	job.mu.Lock()
	if job.finished {
		job.mu.Unlock()
		return
	}
	var out []byte
	var seq uint64
	if isStderr {
		out = job.errRed.Write(raw)
		if len(out) > 0 {
			job.errSeq++
			seq = job.errSeq
		}
	} else {
		out = job.outRed.Write(raw)
		if len(out) > 0 {
			job.outSeq++
			seq = job.outSeq
		}
	}
	job.mu.Unlock()

	if len(out) == 0 {
		return
	}
	op := "stream_stdout"
	if isStderr {
		op = "stream_stderr"
	}
	b.sendBridgeStreamMsg(remoteproto.BridgeMessage{
		Op:     op,
		SlotID: job.slotID,
		Chunk: &remoteproto.StreamChunkPayload{
			ReqID:   job.reqID,
			Seq:     seq,
			DataB64: base64.StdEncoding.EncodeToString(out),
		},
	})
}

func (b *Broker) handleRemoteStreamExit(ep remoteproto.ExecExitPayload) {
	b.streamMu.Lock()
	job := b.activeStream
	b.streamMu.Unlock()
	if job == nil || job.reqID != ep.ReqID {
		return
	}
	select {
	case job.exitCh <- ep:
	default:
	}
}

func (b *Broker) handleBridgeStreamStdin(slotID string, chunk remoteproto.StreamChunkPayload) {
	b.streamMu.Lock()
	job := b.activeStream
	b.streamMu.Unlock()
	if job == nil || job.slotID != slotID {
		return
	}
	chunk.ReqID = job.reqID
	// Ignore stdin frame error because the remote reader handles socket disconnect.
	_ = b.writeRemoteFrame(remoteproto.FrameExecStdin, chunk)
}

func (b *Broker) cancelActiveStreamBySlot(slotID string) {
	b.streamMu.Lock()
	job := b.activeStream
	b.streamMu.Unlock()
	if job != nil && (slotID == "" || job.slotID == slotID) {
		job.cancel()
	}
}

func (b *Broker) handleCancelStreamPrompt(ctx context.Context) {
	b.streamMu.Lock()
	job := b.activeStream
	b.streamMu.Unlock()
	if job == nil {
		b.outln("[agbox-review] No active streaming commands.")
		return
	}
	b.outf("Active streaming command: [%s] %s\nCancel it? [y/N]: ", job.reqID, job.preview)
	line, err := b.readLinePoll(ctx)
	if err != nil {
		return
	}
	if strings.ToLower(strings.TrimSpace(line)) == "y" {
		job.cancel()
		b.outf("[agbox-review] Sent CANCEL for streaming command [%s].\n", job.reqID)
	}
}

func (b *Broker) handleConnectRemotePrompt(ctx context.Context, runCtx context.Context, cancelRun context.CancelFunc) {
	b.remoteMu.Lock()
	paired := b.paired
	addr := b.remoteAddr
	b.remoteMu.Unlock()
	if paired {
		b.outf("Connected to remote %s. Disconnect remote daemon? [y/N]: ", remoteproto.SanitizeLine(addr))
		line, err := b.readLinePoll(ctx)
		if err != nil || strings.ToLower(strings.TrimSpace(line)) != "y" {
			return
		}
		b.cancelActiveStreamBySlot("")
		b.sendByeAndClose()
		b.remoteMu.Lock()
		b.paired = false
		b.remoteAddr = ""
		b.noRemote = true
		b.remoteMu.Unlock()
		b.outln("[agbox-review] Disconnected from remote daemon.")
		return
	}
	b.out("Enter remote daemon address (<HOST:PORT>, Enter to cancel): ")
	line, err := b.readLinePoll(ctx)
	if err != nil {
		return
	}
	target := strings.TrimSpace(line)
	if target == "" {
		return
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		b.errf("[agbox-review] Invalid remote address %q (expected HOST:PORT): %v\n", remoteproto.SanitizeLine(target), err)
		return
	}
	b.remoteMu.Lock()
	b.remoteAddr = target
	b.remoteMu.Unlock()
	if err := b.pairRemote(ctx); err != nil {
		b.errf("[agbox-review] Remote pairing failed: %v\n", err)
		b.remoteMu.Lock()
		b.remoteAddr = ""
		b.remoteMu.Unlock()
		return
	}
	b.remoteMu.Lock()
	b.noRemote = false
	b.remoteMu.Unlock()
	go b.remoteSupervisorLoop(runCtx, cancelRun)
	b.triggerSandboxReattach()
	b.outf("[agbox-review] Connected to remote %s.\n", remoteproto.SanitizeLine(target))
}
