package remotedaemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agbox/internal/remoteproto"
)

func TestExecuteCommandStreamHappyPathAndBidirectionalIO(t *testing.T) {
	wd := t.TempDir()
	cfg := ExecConfig{
		SanitizedPATH: "/usr/bin:/bin",
		DefaultCWD:    wd,
		AllowCWD:      []string{wd},
		ExecTimeout:   10 * time.Second,
	}

	stdinCh := make(chan remoteproto.StreamChunkPayload, 4)
	stdinCh <- remoteproto.StreamChunkPayload{
		ReqID:   "stream-happy",
		Seq:     1,
		DataB64: base64.StdEncoding.EncodeToString([]byte("hello ")),
	}
	stdinCh <- remoteproto.StreamChunkPayload{
		ReqID:   "stream-happy",
		Seq:     2,
		DataB64: base64.StdEncoding.EncodeToString([]byte("world\n")),
		EOF:     true,
	}
	close(stdinCh)

	var (
		mu        sync.Mutex
		stdoutBuf bytes.Buffer
		stderrBuf bytes.Buffer
	)

	exitPayload := ExecuteCommandStream(
		context.Background(),
		cfg,
		remoteproto.ExecRequest{
			ReqID:      "stream-happy",
			Executable: "sh",
			Args:       []string{"-c", `IFS= read -r line; printf "OUT:%s\n" "$line"; printf "ERR:%s\n" "$line" >&2`},
			CWD:        wd,
			Stream:     true,
		},
		stdinCh,
		func(chunk []byte) error {
			mu.Lock()
			stdoutBuf.Write(chunk)
			mu.Unlock()
			return nil
		},
		func(chunk []byte) error {
			mu.Lock()
			stderrBuf.Write(chunk)
			mu.Unlock()
			return nil
		},
	)

	if exitPayload.Status != remoteproto.StatusCompleted || exitPayload.ExitCode != 0 {
		t.Fatalf("unexpected exit payload: %+v", exitPayload)
	}
	if exitPayload.Truncated {
		t.Fatalf("unexpected truncation: %+v", exitPayload)
	}
	if stdoutBuf.String() != "OUT:hello world\n" {
		t.Fatalf("unexpected stdout: %q", stdoutBuf.String())
	}
	if stderrBuf.String() != "ERR:hello world\n" {
		t.Fatalf("unexpected stderr: %q", stderrBuf.String())
	}
	if exitPayload.StdoutBytes != int64(stdoutBuf.Len()) || exitPayload.StderrBytes != int64(stderrBuf.Len()) {
		t.Fatalf("byte count mismatch: payload=%+v", exitPayload)
	}
}

func TestExecuteCommandStreamCancelKillsProcessGroup(t *testing.T) {
	wd := t.TempDir()
	cfg := ExecConfig{
		SanitizedPATH: "/usr/bin:/bin",
		DefaultCWD:    wd,
		AllowCWD:      []string{wd},
		ExecTimeout:   30 * time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	childPIDCh := make(chan int, 1)
	var lineBuf bytes.Buffer
	var mu sync.Mutex

	doneCh := make(chan remoteproto.ExecExitPayload, 1)
	go func() {
		doneCh <- ExecuteCommandStream(
			ctx,
			cfg,
			remoteproto.ExecRequest{
				ReqID:      "stream-cancel",
				Executable: "sh",
				Args:       []string{"-c", "sleep 30 & echo $!; wait"},
				CWD:        wd,
				Stream:     true,
			},
			nil,
			func(chunk []byte) error {
				mu.Lock()
				lineBuf.Write(chunk)
				s := lineBuf.String()
				mu.Unlock()
				if idx := strings.IndexByte(s, '\n'); idx >= 0 {
					if pid, err := strconv.Atoi(strings.TrimSpace(s[:idx])); err == nil && pid > 0 {
						select {
						case childPIDCh <- pid:
						default:
						}
					}
				}
				return nil
			},
			nil,
		)
	}()

	var childPID int
	select {
	case childPID = <-childPIDCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for background child PID")
	}

	cancel()

	var exitPayload remoteproto.ExecExitPayload
	select {
	case exitPayload = <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ExecuteCommandStream to exit after cancel")
	}

	if exitPayload.Status != remoteproto.StatusDenied || exitPayload.ExitCode != remoteproto.DenyExitCode {
		t.Fatalf("expected StatusDenied/126 on cancel, got %+v", exitPayload)
	}

	// Verify the background child in the same process group was terminated.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		err := syscall.Kill(childPID, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("background child process %d still alive after process-group cancel", childPID)
}

func TestExecuteCommandStreamByteCapsAndClamp(t *testing.T) {
	wd := t.TempDir()
	cfg := ExecConfig{
		SanitizedPATH: "/usr/bin:/bin",
		DefaultCWD:    wd,
		AllowCWD:      []string{wd},
		ExecTimeout:   10 * time.Second,
	}

	t.Run("output_byte_cap", func(t *testing.T) {
		var received int
		exitPayload := ExecuteCommandStream(
			context.Background(),
			cfg,
			remoteproto.ExecRequest{
				ReqID:                "stream-outcap",
				Executable:           "sh",
				Args:                 []string{"-c", "dd if=/dev/zero bs=1024 count=8 2>/dev/null"},
				CWD:                  wd,
				Stream:               true,
				MaxStreamOutputBytes: 64,
			},
			nil,
			func(chunk []byte) error {
				received += len(chunk)
				return nil
			},
			nil,
		)
		if !exitPayload.Truncated {
			t.Fatalf("expected Truncated=true when output exceeds cap, got %+v", exitPayload)
		}
		if received > 64 {
			t.Fatalf("received %d bytes exceeding 64-byte cap", received)
		}
	})

	t.Run("stdin_byte_cap", func(t *testing.T) {
		stdinCh := make(chan remoteproto.StreamChunkPayload, 2)
		stdinCh <- remoteproto.StreamChunkPayload{
			ReqID:   "stream-incap",
			Seq:     1,
			DataB64: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("A"), 64)),
		}
		close(stdinCh)

		exitPayload := ExecuteCommandStream(
			context.Background(),
			cfg,
			remoteproto.ExecRequest{
				ReqID:               "stream-incap",
				Executable:          "cat",
				CWD:                 wd,
				Stream:              true,
				MaxStreamStdinBytes: 16,
			},
			stdinCh,
			nil,
			nil,
		)
		if !exitPayload.Truncated {
			t.Fatalf("expected Truncated=true when stdin exceeds cap, got %+v", exitPayload)
		}
	})

	t.Run("clamp_above_limit", func(t *testing.T) {
		var out bytes.Buffer
		exitPayload := ExecuteCommandStream(
			context.Background(),
			cfg,
			remoteproto.ExecRequest{
				ReqID:                "stream-clamp",
				Executable:           "echo",
				Args:                 []string{"ok"},
				CWD:                  wd,
				Stream:               true,
				MaxStreamStdinBytes:  remoteproto.MaxStreamBytesLimit + 4096,
				MaxStreamOutputBytes: remoteproto.MaxStreamBytesLimit + 4096,
			},
			nil,
			func(chunk []byte) error {
				out.Write(chunk)
				return nil
			},
			nil,
		)
		if exitPayload.Status != remoteproto.StatusCompleted || exitPayload.ExitCode != 0 || strings.TrimSpace(out.String()) != "ok" {
			t.Fatalf("expected clamped request to succeed, got payload=%+v out=%q", exitPayload, out.String())
		}
	})
}

func TestExecuteCommandStreamErrorsAndTimeout(t *testing.T) {
	wd := t.TempDir()
	cfg := ExecConfig{
		SanitizedPATH: "/usr/bin:/bin",
		DefaultCWD:    wd,
		AllowCWD:      []string{wd},
		ExecTimeout:   5 * time.Second,
	}

	// Missing executable returns StatusCompleted with exit code 127.
	var errOut bytes.Buffer
	ep := ExecuteCommandStream(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:      "missing-exe",
		Executable: "nonexistent-agbox-stream-binary-xyz",
		CWD:        wd,
		Stream:     true,
	}, nil, nil, func(chunk []byte) error {
		errOut.Write(chunk)
		return nil
	})
	if ep.Status != remoteproto.StatusCompleted || ep.ExitCode != 127 || errOut.Len() == 0 {
		t.Fatalf("expected exit 127 for missing executable, got %+v stderr=%q", ep, errOut.String())
	}

	// NUL byte in argument returns StatusDenied.
	ep = ExecuteCommandStream(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:      "nul-arg",
		Executable: "echo",
		Args:       []string{"bad\x00arg"},
		CWD:        wd,
		Stream:     true,
	}, nil, nil, nil)
	if ep.Status != remoteproto.StatusDenied || ep.ExitCode != remoteproto.DenyExitCode {
		t.Fatalf("expected StatusDenied for NUL arg, got %+v", ep)
	}

	// Pre-canceled context returns StatusDenied instead of exit 126 StatusCompleted.
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	ep = ExecuteCommandStream(preCtx, cfg, remoteproto.ExecRequest{
		ReqID:      "precanceled",
		Executable: "echo",
		Args:       []string{"hi"},
		CWD:        wd,
		Stream:     true,
	}, nil, nil, nil)
	if ep.Status != remoteproto.StatusDenied || ep.ExitCode != remoteproto.DenyExitCode {
		t.Fatalf("expected StatusDenied for pre-canceled ctx, got %+v", ep)
	}

	// Timeout returns StatusTimeout and TimeoutExitCode.
	ep = ExecuteCommandStream(context.Background(), cfg, remoteproto.ExecRequest{
		ReqID:          "stream-timeout",
		Executable:     "sleep",
		Args:           []string{"10"},
		CWD:            wd,
		Stream:         true,
		ExecTimeoutSec: 1,
	}, nil, nil, nil)
	if ep.Status != remoteproto.StatusTimeout || ep.ExitCode != remoteproto.TimeoutExitCode {
		t.Fatalf("expected StatusTimeout/124, got %+v", ep)
	}
}

func TestDaemonBusyStreamingReply(t *testing.T) {
	wd := t.TempDir()
	d, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		AllowCWD:   []string{wd},
		Stdout:     io.Discard,
		Stderr:     io.Discard,
		PromptConfirm: func(_ context.Context, _, _ string) (bool, error) {
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := d.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Ignore serve error because test cancels daemon context on teardown.
		_ = d.Serve(ctx)
	}()
	defer d.Close()

	cliID, err := remoteproto.GenerateEphemeralIdentity("busy-stream-client")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := pairTestClient(t, addr.String(), cliID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIgnoreTestErr(sess.conn)

	// Start a blocking command to occupy the single command slot.
	if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecReq, remoteproto.ExecRequest{
		ReqID:          "first-cmd",
		Executable:     "sleep",
		Args:           []string{"30"},
		CWD:            wd,
		ExecTimeoutSec: 30,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.cmdMu.Lock()
		active := d.activeCmdID == "first-cmd"
		d.cmdMu.Unlock()
		if active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for first-cmd to occupy command slot")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Send a second streaming request while busy and expect FrameExecExit with StatusDenied.
	if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecReq, remoteproto.ExecRequest{
		ReqID:      "busy-stream-cmd",
		Executable: "echo",
		Args:       []string{"hi"},
		CWD:        wd,
		Stream:     true,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}

	if err := sess.conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	typ, payload, _, err := remoteproto.ReadFrame(sess.conn, remoteproto.PostAuthMaxFrameBytes)
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if typ != remoteproto.FrameExecExit {
		t.Fatalf("expected FrameExecExit for busy streaming request, got %q", typ)
	}
	var ep remoteproto.ExecExitPayload
	if err := remoteproto.DecodeStrict(payload, &ep); err != nil {
		t.Fatalf("decode ExecExitPayload: %v", err)
	}
	if ep.ReqID != "busy-stream-cmd" || ep.Status != remoteproto.StatusDenied || ep.ExitCode != remoteproto.DenyExitCode {
		t.Fatalf("unexpected busy streaming exit payload: %+v", ep)
	}

	// Cancel first-cmd so teardown finishes immediately.
	if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameCancel, remoteproto.CancelPayload{ReqID: "first-cmd"}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
}

func TestDaemonLiveTLSStreamingFeedActiveStdinAndCaps(t *testing.T) {
	wd := t.TempDir()
	d, err := New(Config{
		ListenAddr:     "127.0.0.1:0",
		AllowCWD:       []string{wd},
		MaxStdinBytes:  128,
		ExecTimeout:    10 * time.Second,
		IdleTimeout:    30 * time.Second,
		ReconnectGrace: 5 * time.Second,
		Stdout:         io.Discard,
		Stderr:         io.Discard,
		PromptConfirm: func(_ context.Context, _, _ string) (bool, error) {
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := d.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Ignore serve error because test cancels daemon context on teardown.
		_ = d.Serve(ctx)
	}()
	defer d.Close()

	cliID, err := remoteproto.GenerateEphemeralIdentity("live-stream-client")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := pairTestClient(t, addr.String(), cliID, true)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIgnoreTestErr(sess.conn)

	readUntilExit := func(t *testing.T, wantReqID string) (string, string, remoteproto.ExecExitPayload) {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		for {
			if err := sess.conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			typ, payload, _, err := remoteproto.ReadFrame(sess.conn, remoteproto.PostAuthMaxFrameBytes)
			if err != nil {
				t.Fatalf("ReadFrame failed while waiting for %s: %v", wantReqID, err)
			}
			switch typ {
			case remoteproto.FramePing:
				continue
			case remoteproto.FrameExecStdout:
				var ch remoteproto.StreamChunkPayload
				if err := remoteproto.DecodeStrict(payload, &ch); err != nil {
					t.Fatalf("decode stdout chunk: %v", err)
				}
				raw, err := base64.StdEncoding.DecodeString(ch.DataB64)
				if err != nil {
					t.Fatalf("decode stdout base64: %v", err)
				}
				outBuf.Write(raw)
			case remoteproto.FrameExecStderr:
				var ch remoteproto.StreamChunkPayload
				if err := remoteproto.DecodeStrict(payload, &ch); err != nil {
					t.Fatalf("decode stderr chunk: %v", err)
				}
				raw, err := base64.StdEncoding.DecodeString(ch.DataB64)
				if err != nil {
					t.Fatalf("decode stderr base64: %v", err)
				}
				errBuf.Write(raw)
			case remoteproto.FrameExecExit:
				var ep remoteproto.ExecExitPayload
				if err := remoteproto.DecodeStrict(payload, &ep); err != nil {
					t.Fatalf("decode exit payload: %v", err)
				}
				if ep.ReqID != wantReqID {
					t.Fatalf("exit ReqID = %q, want %q", ep.ReqID, wantReqID)
				}
				return outBuf.String(), errBuf.String(), ep
			default:
				t.Fatalf("unexpected frame %q while waiting for %s", typ, wantReqID)
			}
		}
	}

	t.Run("stdin_chunks_and_eof", func(t *testing.T) {
		const reqID = "tls-stdin-1"
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecReq, remoteproto.ExecRequest{
			ReqID:      reqID,
			Executable: "cat",
			CWD:        wd,
			Stream:     true,
		}, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecStdin, remoteproto.StreamChunkPayload{
			ReqID:   reqID,
			Seq:     1,
			DataB64: base64.StdEncoding.EncodeToString([]byte("hello ")),
		}, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecStdin, remoteproto.StreamChunkPayload{
			ReqID:   reqID,
			Seq:     2,
			DataB64: base64.StdEncoding.EncodeToString([]byte("tls-stream\n")),
			EOF:     true,
		}, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}

		stdout, stderr, ep := readUntilExit(t, reqID)
		if ep.Status != remoteproto.StatusCompleted || ep.ExitCode != 0 {
			t.Fatalf("unexpected exit payload: %+v stderr=%q", ep, stderr)
		}
		if stdout != "hello tls-stream\n" {
			t.Fatalf("stdout = %q, want %q", stdout, "hello tls-stream\n")
		}
	})

	t.Run("early_stdin_close_does_not_kill_child", func(t *testing.T) {
		const reqID = "tls-early-close"
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecReq, remoteproto.ExecRequest{
			ReqID:      reqID,
			Executable: "sh",
			Args:       []string{"-c", "head -n 1; sleep 0.2; echo AFTER_HEAD"},
			CWD:        wd,
			Stream:     true,
		}, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		// Send the first line, then flood >64 trailing chunks after head -n 1 closes stdin.
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecStdin, remoteproto.StreamChunkPayload{
			ReqID:   reqID,
			Seq:     1,
			DataB64: base64.StdEncoding.EncodeToString([]byte("first-line\n")),
		}, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		trailing := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("T"), 64))
		for seq := uint64(2); seq <= 100; seq++ {
			if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecStdin, remoteproto.StreamChunkPayload{
				ReqID:   reqID,
				Seq:     seq,
				DataB64: trailing,
				EOF:     seq == 100,
			}, remoteproto.PostAuthMaxFrameBytes); err != nil {
				t.Fatal(err)
			}
		}

		stdout, stderr, ep := readUntilExit(t, reqID)
		if ep.Status != remoteproto.StatusCompleted || ep.ExitCode != 0 {
			t.Fatalf("child failed after early stdin close: %+v stderr=%q", ep, stderr)
		}
		if !strings.Contains(stdout, "first-line\n") || !strings.Contains(stdout, "AFTER_HEAD\n") {
			t.Fatalf("unexpected stdout after early stdin close: %q", stdout)
		}
	})

	t.Run("oversized_initial_stdin_b64_denied", func(t *testing.T) {
		const reqID = "tls-oversize-stdin"
		// Exceeds daemon MaxStdinBytes (128).
		if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameExecReq, remoteproto.ExecRequest{
			ReqID:      reqID,
			Executable: "cat",
			CWD:        wd,
			Stream:     true,
			StdinB64:   base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("X"), 256)),
		}, remoteproto.PostAuthMaxFrameBytes); err != nil {
			t.Fatal(err)
		}

		_, _, ep := readUntilExit(t, reqID)
		if ep.Status != remoteproto.StatusDenied || ep.ExitCode != remoteproto.DenyExitCode {
			t.Fatalf("expected StatusDenied for oversized StdinB64, got %+v", ep)
		}

		// Also verify MaxStreamStdinBytes cap on initial StdinB64 directly.
		directCfg := ExecConfig{
			SanitizedPATH: "/usr/bin:/bin",
			DefaultCWD:    wd,
			AllowCWD:      []string{wd},
			ExecTimeout:   5 * time.Second,
		}
		directEP := ExecuteCommandStream(context.Background(), directCfg, remoteproto.ExecRequest{
			ReqID:               "direct-oversize-stdin",
			Executable:          "cat",
			CWD:                 wd,
			Stream:              true,
			MaxStreamStdinBytes: 16,
			StdinB64:            base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("Y"), 32)),
		}, nil, nil, nil)
		if directEP.Status != remoteproto.StatusDenied || directEP.ExitCode != remoteproto.DenyExitCode {
			t.Fatalf("expected StatusDenied when initial StdinB64 exceeds MaxStreamStdinBytes, got %+v", directEP)
		}
	})

	// Send FrameBye so the daemon exits cleanly.
	if _, err := remoteproto.WriteFrame(sess.conn, remoteproto.FrameBye, nil, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
}
