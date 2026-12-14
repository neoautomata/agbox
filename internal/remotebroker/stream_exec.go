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
	reqID       string
	slotID      string
	sandbox     string
	preview     string
	cancel      context.CancelFunc
	outRed      *remoteproto.StreamRedactor
	errRed      *remoteproto.StreamRedactor
	cliOutRed   *remoteproto.StreamRedactor
	cliErrRed   *remoteproto.StreamRedactor
	cliRedacted int
	exitCh      chan remoteproto.ExecExitPayload
	mu          sync.Mutex
	outSeq      uint64
	errSeq      uint64
	finished    bool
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

	// Ignore denyAll and err here. If hot-reload entered DENY-ALL after dispatch, redaction uses the pre-dispatch snapshot pol.
	polNow, _, _ := b.reloader.Current()
	if polNow == nil {
		polNow = pol
	}
	enableBuiltin := true
	var polExtra []string
	if polNow != nil {
		enableBuiltin = polNow.AutoRedact.AutoRedactEnabled()
		polExtra = polNow.AutoRedact.ExtraPatterns
	}
	polRedactor, rErr := remoteproto.NewRedactor(enableBuiltin, polExtra)
	if rErr != nil {
		b.errf("[agbox-remote] WARN: policy redactor failed (%v). Falling back to built-in redactor.\n", rErr)
		var fbErr error
		polRedactor, fbErr = remoteproto.NewRedactor(true, nil)
		if fbErr != nil {
			b.errf("[agbox-remote] ERROR: built-in redactor failed (%v). Denying.\n", fbErr)
			b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(staged.ReqID, ""))
			return
		}
	}
	var cliOutRed, cliErrRed *remoteproto.StreamRedactor
	if len(b.cfg.ExtraRedactPatterns) > 0 {
		cliRed, cErr := remoteproto.NewRedactor(false, b.cfg.ExtraRedactPatterns)
		if cErr != nil {
			b.errf("[agbox-remote] ERROR: CLI redactor failed (%v). Denying.\n", cErr)
			b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(staged.ReqID, ""))
			return
		}
		cliOutRed = remoteproto.NewStreamRedactor(cliRed)
		cliErrRed = remoteproto.NewStreamRedactor(cliRed)
	}

	jobCtx, cancel := context.WithCancel(parentCtx)
	job := &activeStreamJob{
		reqID:     staged.ReqID,
		slotID:    item.slotID,
		sandbox:   item.sandbox,
		preview:   remoteproto.FormatShellPreview(staged.Executable, staged.Args),
		cancel:    cancel,
		outRed:    remoteproto.NewStreamRedactor(polRedactor),
		errRed:    remoteproto.NewStreamRedactor(polRedactor),
		cliOutRed: cliOutRed,
		cliErrRed: cliErrRed,
		exitCh:    make(chan remoteproto.ExecExitPayload, 1),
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
				job.mu.Lock()
				totalRedacted := job.outRed.RedactedCount() + job.errRed.RedactedCount() + job.cliRedacted
				if job.cliOutRed != nil {
					totalRedacted += job.cliOutRed.RedactedCount()
				}
				if job.cliErrRed != nil {
					totalRedacted += job.cliErrRed.RedactedCount()
				}
				job.mu.Unlock()
				ep.RedactedCount = totalRedacted
				b.finishStreamJob(job, ep, remoteID)
				return
			}
		}
	}()
}

func (b *Broker) redactStreamChunkLocked(job *activeStreamJob, isStderr bool, raw []byte) []byte {
	polRed, cliRed := job.outRed, job.cliOutRed
	if isStderr {
		polRed, cliRed = job.errRed, job.cliErrRed
	}
	out := polRed.Write(raw)
	if len(out) == 0 {
		return nil
	}
	if cliRed != nil {
		return cliRed.Write(out)
	}
	if len(b.cliRedactRules) > 0 {
		var n int
		out, n = b.applyCLIRedact(out)
		job.cliRedacted += n
	}
	return out
}

func (b *Broker) flushOneStreamRedactorLocked(job *activeStreamJob, isStderr bool, eof bool) []byte {
	polRed, cliRed := job.outRed, job.cliOutRed
	if isStderr {
		polRed, cliRed = job.errRed, job.cliErrRed
	}
	var out []byte
	if eof {
		out = polRed.Close()
		if cliRed != nil {
			if len(out) > 0 {
				out = append(cliRed.Write(out), cliRed.Close()...)
			} else {
				out = cliRed.Close()
			}
			return out
		}
	} else {
		out = polRed.FlushIdle()
		if cliRed != nil {
			if len(out) > 0 {
				out = cliRed.Write(out)
			}
			if idle := cliRed.FlushIdle(); len(idle) > 0 {
				out = append(out, idle...)
			}
			return out
		}
	}
	if len(out) > 0 && len(b.cliRedactRules) > 0 {
		var n int
		out, n = b.applyCLIRedact(out)
		job.cliRedacted += n
	}
	return out
}

func (b *Broker) flushStreamRedactors(job *activeStreamJob, eof bool) {
	job.mu.Lock()
	if job.finished {
		job.mu.Unlock()
		return
	}
	outBytes := b.flushOneStreamRedactorLocked(job, false, eof)
	errBytes := b.flushOneStreamRedactorLocked(job, true, eof)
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
	out := b.redactStreamChunkLocked(job, isStderr, raw)
	var seq uint64
	if len(out) > 0 {
		if isStderr {
			job.errSeq++
			seq = job.errSeq
		} else {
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
		b.remoteMu.Lock()
		b.paired = false
		b.remoteAddr = ""
		b.noRemote = true
		rCancel := b.remoteCancel
		b.remoteCancel = nil
		b.remoteMu.Unlock()
		if rCancel != nil {
			rCancel()
		}
		b.sendByeAndCloseRemote()
		b.failAllRespWaiters()
		b.triggerSandboxReattach()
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
	b.startRemoteSupervisor(runCtx, cancelRun)
	b.triggerSandboxReattach()
	b.outf("[agbox-review] Connected to remote %s.\n", remoteproto.SanitizeLine(target))
}
