package remotedaemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"agbox/internal/remoteproto"

	"golang.org/x/sys/unix"
)

// ExecuteCommandStream runs one approved command with real-time bidirectional
// standard streams (no PTY) and enforces byte caps, timeout, and -pgid cleanup.
func ExecuteCommandStream(
	ctx context.Context,
	cfg ExecConfig,
	req remoteproto.ExecRequest,
	stdinCh <-chan remoteproto.StreamChunkPayload,
	onStdout func([]byte) error,
	onStderr func([]byte) error,
) remoteproto.ExecExitPayload {
	return executeCommandStream(ctx, cfg, req, stdinCh, nil, onStdout, onStderr)
}

func executeCommandStream(
	ctx context.Context,
	cfg ExecConfig,
	req remoteproto.ExecRequest,
	stdinCh <-chan remoteproto.StreamChunkPayload,
	stdinDone chan<- struct{},
	onStdout func([]byte) error,
	onStderr func([]byte) error,
) remoteproto.ExecExitPayload {
	var closeStdinDoneOnce sync.Once
	closeStdinDone := func() {
		if stdinDone != nil {
			closeStdinDoneOnce.Do(func() { close(stdinDone) })
		}
	}
	defer closeStdinDone()

	start := time.Now()
	denyExit := func(note string) remoteproto.ExecExitPayload {
		return remoteproto.ExecExitPayload{
			ReqID:        req.ReqID,
			Status:       remoteproto.StatusDenied,
			ExitCode:     remoteproto.DenyExitCode,
			DurationMS:   time.Since(start).Milliseconds(),
			OperatorNote: note,
		}
	}

	resolvedExe, err := LookPathIn(cfg.SanitizedPATH, req.Executable)
	if err != nil {
		if onStderr != nil {
			// Ignore stderr callback error because executable lookup already failed.
			_ = onStderr([]byte(err.Error() + "\n"))
		}
		return remoteproto.ExecExitPayload{
			ReqID:      req.ReqID,
			Status:     remoteproto.StatusCompleted,
			ExitCode:   127,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	for _, a := range req.Args {
		if strings.ContainsRune(a, 0) {
			return denyExit("")
		}
	}

	maxStdin := remoteproto.DefaultStreamStdinBytes
	if req.MaxStreamStdinBytes > 0 {
		maxStdin = req.MaxStreamStdinBytes
	}
	if maxStdin > remoteproto.MaxStreamBytesLimit {
		maxStdin = remoteproto.MaxStreamBytesLimit
	}

	maxOut := req.MaxStreamOutputBytes
	if maxOut <= 0 {
		maxOut = remoteproto.DefaultStreamOutputBytes
	}
	if maxOut > remoteproto.MaxStreamBytesLimit {
		maxOut = remoteproto.MaxStreamBytesLimit
	}

	execTimeout := cfg.ExecTimeout
	if execTimeout <= 0 {
		execTimeout = time.Duration(remoteproto.DefaultExecTimeoutSec) * time.Second
	}
	if req.ExecTimeoutSec > 0 {
		reqDur := time.Duration(req.ExecTimeoutSec) * time.Second
		if reqDur < execTimeout {
			execTimeout = reqDur
		}
	}

	dirFD, canonicalCWD, err := PinCWD(req.CWD, cfg.DefaultCWD, cfg.AllowCWD, req.AllowCWDScope, req.DenyCWDScopes)
	if err != nil {
		return denyExit("")
	}
	dirFDClosed := false
	closeDirFD := func() {
		if !dirFDClosed {
			// Ignore close error on pinned working directory descriptor.
			_ = unix.Close(dirFD)
			dirFDClosed = true
		}
	}
	defer closeDirFD()

	// Decode any initial static stdin submitted before host upgraded the command to streaming.
	var initialStdin []byte
	if req.StdinB64 != "" {
		dec, dErr := base64.StdEncoding.DecodeString(req.StdinB64)
		if dErr != nil {
			return denyExit("")
		}
		if len(dec) > maxStdin || (cfg.MaxStdinBytes > 0 && len(dec) > cfg.MaxStdinBytes) {
			return denyExit("")
		}
		initialStdin = dec
	}

	runCtx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, resolvedExe, req.Args...)
	cmd.Path = resolvedExe
	cmd.Args = append([]string{req.Executable}, req.Args...)
	cmd.Dir = fmt.Sprintf("/proc/self/fd/%d", dirFD)
	cmd.Env = BuildCleanEnv(cfg, canonicalCWD)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 2 * time.Second

	var childPID atomic.Int32
	killGroup := func() {
		if pid := childPID.Load(); pid > 0 {
			// Ignore kill error because the process group may have already exited.
			_ = syscall.Kill(-int(pid), syscall.SIGKILL)
			return
		}
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			// Ignore kill error because the process group may have already exited.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	cmd.Cancel = func() error {
		killGroup()
		return nil
	}

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return denyExit("")
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		// Ignore close error because stdout pipe creation already failed.
		_ = stdinPipe.Close()
		return denyExit("")
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		// Ignore close error because stderr pipe creation already failed.
		_ = stdinPipe.Close()
		// Ignore close error because stderr pipe creation already failed.
		_ = stdoutPipe.Close()
		return denyExit("")
	}

	if err := startWithNoNewPrivs(cmd, !cfg.AllowNewPrivs); err != nil {
		closeDirFD()
		// Ignore close error because command startup already failed.
		_ = stdinPipe.Close()
		// Ignore close error because command startup already failed.
		_ = stdoutPipe.Close()
		// Ignore close error because command startup already failed.
		_ = stderrPipe.Close()
		if errors.Is(ctx.Err(), context.Canceled) {
			return denyExit("")
		}
		if onStderr != nil {
			// Ignore stderr callback error because command startup already failed.
			_ = onStderr([]byte(fmt.Sprintf("start command: %v\n", err)))
		}
		return remoteproto.ExecExitPayload{
			ReqID:      req.ReqID,
			Status:     remoteproto.StatusCompleted,
			ExitCode:   126,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if cmd.Process != nil {
		childPID.Store(int32(cmd.Process.Pid))
	}
	closeDirFD()

	var (
		totalOut    atomic.Int64
		stdoutBytes atomic.Int64
		stderrBytes atomic.Int64
		truncated   atomic.Bool
		ioWG        sync.WaitGroup
	)

	// Stdin pump goroutine.
	go func() {
		defer func() {
			closeStdinDone()
			// Ignore close error because the stdin pump already finished.
			_ = stdinPipe.Close()
		}()
		var written int64
		if len(initialStdin) > 0 {
			if _, wErr := io.Copy(stdinPipe, bytes.NewReader(initialStdin)); wErr != nil {
				return
			}
			written += int64(len(initialStdin))
		}
		if stdinCh == nil {
			return
		}
		for {
			select {
			case <-runCtx.Done():
				return
			case chunk, ok := <-stdinCh:
				if !ok {
					return
				}
				if chunk.DataB64 != "" {
					raw, dErr := base64.StdEncoding.DecodeString(chunk.DataB64)
					if dErr != nil {
						killGroup()
						return
					}
					written += int64(len(raw))
					if written > int64(maxStdin) {
						truncated.Store(true)
						killGroup()
						return
					}
					if _, wErr := stdinPipe.Write(raw); wErr != nil {
						return
					}
				}
				if chunk.EOF {
					return
				}
			}
		}
	}()

	pumpOut := func(r io.Reader, counter *atomic.Int64, cb func([]byte) error) {
		defer ioWG.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rErr := r.Read(buf)
			if n > 0 {
				if totalOut.Add(int64(n)) > int64(maxOut) {
					truncated.Store(true)
					killGroup()
					return
				}
				counter.Add(int64(n))
				if cb != nil {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					if cbErr := cb(cp); cbErr != nil {
						killGroup()
						return
					}
				}
			}
			if rErr != nil {
				return
			}
		}
	}

	ioWG.Add(2)
	go pumpOut(stdoutPipe, &stdoutBytes, onStdout)
	go pumpOut(stderrPipe, &stderrBytes, onStderr)

	ioWG.Wait()
	waitErr := cmd.Wait()
	durMS := time.Since(start).Milliseconds()

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return remoteproto.ExecExitPayload{
			ReqID:       req.ReqID,
			Status:      remoteproto.StatusTimeout,
			ExitCode:    remoteproto.TimeoutExitCode,
			DurationMS:  durMS,
			TimeoutSec:  int(execTimeout / time.Second),
			StdoutBytes: stdoutBytes.Load(),
			StderrBytes: stderrBytes.Load(),
			Truncated:   truncated.Load(),
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return denyExit("")
	}

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				exitCode = 128 + int(ws.Signal())
			} else {
				exitCode = exitErr.ExitCode()
			}
		} else {
			exitCode = 1
		}
	}
	return remoteproto.ExecExitPayload{
		ReqID:       req.ReqID,
		Status:      remoteproto.StatusCompleted,
		ExitCode:    exitCode,
		DurationMS:  durMS,
		StdoutBytes: stdoutBytes.Load(),
		StderrBytes: stderrBytes.Load(),
		Truncated:   truncated.Load(),
	}
}
