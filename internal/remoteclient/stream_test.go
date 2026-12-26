package remoteclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agbox/internal/remotebridge"
	"agbox/internal/remoteproto"
)

func setupFakeStreamBridgeDirs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, sub := range []string{"req", "done", "resp", "stream"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
	}
	return root
}

func waitForReqFile(reqDir string) (string, remoteproto.GuestRequest, error) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(reqDir)
		if err == nil && len(entries) > 0 {
			name := entries[0].Name()
			raw, rErr := os.ReadFile(filepath.Join(reqDir, name))
			if rErr == nil && len(raw) > 0 {
				var greq remoteproto.GuestRequest
				if jErr := json.Unmarshal(raw, &greq); jErr == nil {
					return name, greq, nil
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return "", remoteproto.GuestRequest{}, fmt.Errorf("timed out waiting for request file in req/")
}

func TestParseArgsStreamConflicts(t *testing.T) {
	if _, err := parseArgs([]string{"--stream", "--stdin-file", "/tmp/in", "cat"}); err == nil {
		t.Fatal("expected error combining --stream and --stdin-file")
	}
	p, err := parseArgs([]string{"--stream", "cat"})
	if err != nil || !p.Stream || p.Executable != "cat" {
		t.Fatalf("expected --stream parse success, got p=%+v err=%v", p, err)
	}
}

func TestRunStreamLoopHappyPathAndBidirectionalStdin(t *testing.T) {
	bridgeDir := setupFakeStreamBridgeDirs(t)
	reqDir := filepath.Join(bridgeDir, "req")
	streamDir := filepath.Join(bridgeDir, "stream")

	stdinReceived := make(chan string, 1)
	brokerErrCh := make(chan error, 1)

	go func() {
		slotID, greq, err := waitForReqFile(reqDir)
		if err != nil {
			brokerErrCh <- err
			return
		}
		if !greq.Stream || greq.Executable != "cat" {
			brokerErrCh <- os.ErrInvalid
			return
		}
		inFIFO := filepath.Join(streamDir, slotID+".in")
		outFile := filepath.Join(streamDir, slotID+".out")

		if err := syscall.Mkfifo(inFIFO, 0o600); err != nil {
			brokerErrCh <- err
			return
		}

		// Build stream output frames: keepalive, stdout, stderr, and exit.
		exitJSON, err := json.Marshal(remoteproto.ExecExitPayload{
			ReqID:    slotID,
			Status:   remoteproto.StatusCompleted,
			ExitCode: 0,
		})
		if err != nil {
			brokerErrCh <- err
			return
		}
		var outBuf bytes.Buffer
		outBuf.Write(remotebridge.EncodeStreamFrame(remotebridge.StreamFrameKeepalive, nil))
		outBuf.Write(remotebridge.EncodeStreamFrame(remotebridge.StreamFrameStdout, []byte("hello-stdout\n")))
		outBuf.Write(remotebridge.EncodeStreamFrame(remotebridge.StreamFrameStderr, []byte("hello-stderr\n")))
		outBuf.Write(remotebridge.EncodeStreamFrame(remotebridge.StreamFrameExit, exitJSON))
		if err := os.WriteFile(outFile, outBuf.Bytes(), 0o600); err != nil {
			brokerErrCh <- err
			return
		}

		// Read stdin from the FIFO that the client opens in O_WRONLY mode.
		f, err := os.Open(inFIFO)
		if err != nil {
			brokerErrCh <- err
			return
		}
		rawIn, rErr := io.ReadAll(f)
		// Ignore close error on test FIFO reader after reading EOF.
		_ = f.Close()
		if rErr != nil {
			brokerErrCh <- rErr
			return
		}
		stdinReceived <- string(rawIn)
		brokerErrCh <- nil
	}()

	var stdout, stderr bytes.Buffer
	rc := Run(context.Background(), []string{"--stream", "cat"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     strings.NewReader("streamed-stdin-payload\n"),
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if err := <-brokerErrCh; err != nil {
		t.Fatalf("fake broker failed: %v", err)
	}
	if rc != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", rc, stderr.String())
	}
	if stdout.String() != "hello-stdout\n" {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
	if stderr.String() != "hello-stderr\n" {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
	if gotIn := <-stdinReceived; gotIn != "streamed-stdin-payload\n" {
		t.Fatalf("unexpected streamed stdin: %q", gotIn)
	}

	// Client must unlink req/<slotID> after the stream ends.
	entries, err := os.ReadDir(reqDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected req/ to be empty after stream exit, got entries=%d err=%v", len(entries), err)
	}
}

func TestEmitStreamExitStatuses(t *testing.T) {
	cases := []struct {
		name     string
		payload  remoteproto.ExecExitPayload
		wantCode int
		wantSub  string
	}{
		{
			name:     "denied_no_note",
			payload:  remoteproto.ExecExitPayload{Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode},
			wantCode: remoteproto.DenyExitCode,
			wantSub:  remoteproto.DenyErrorMessage,
		},
		{
			name:     "denied_with_note",
			payload:  remoteproto.ExecExitPayload{Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode, OperatorNote: "blocked by policy"},
			wantCode: remoteproto.DenyExitCode,
			wantSub:  "operator note: blocked by policy",
		},
		{
			name:     "timeout",
			payload:  remoteproto.ExecExitPayload{Status: remoteproto.StatusTimeout, ExitCode: remoteproto.TimeoutExitCode, TimeoutSec: 12},
			wantCode: remoteproto.TimeoutExitCode,
			wantSub:  "timed out after 12s",
		},
		{
			name:     "completed_truncated",
			payload:  remoteproto.ExecExitPayload{Status: remoteproto.StatusCompleted, ExitCode: 7, Truncated: true},
			wantCode: 7,
			wantSub:  "the command exceeded the byte cap",
		},
		{
			name:     "completed_out_of_range_exit_code",
			payload:  remoteproto.ExecExitPayload{Status: remoteproto.StatusCompleted, ExitCode: 300},
			wantCode: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			got := emitStreamExit(tc.payload, &stderr)
			if got != tc.wantCode {
				t.Fatalf("emitStreamExit code=%d, want %d (stderr=%q)", got, tc.wantCode, stderr.String())
			}
			if tc.wantSub != "" && !strings.Contains(stderr.String(), tc.wantSub) {
				t.Fatalf("expected stderr to contain %q, got %q", tc.wantSub, stderr.String())
			}
		})
	}
}

func TestRunStreamLoopContextCancel(t *testing.T) {
	bridgeDir := setupFakeStreamBridgeDirs(t)
	reqDir := filepath.Join(bridgeDir, "req")
	streamDir := filepath.Join(bridgeDir, "stream")

	ctx, cancel := WithSignalCancel(context.Background(), syscall.SIGTERM)
	defer cancel()

	// Hold the write end of the .out FIFO open so ReadStreamFrame blocks until ctx cancels.
	fifoOpened := make(chan struct{})
	brokerErrCh := make(chan error, 1)
	go func() {
		slotID, _, err := waitForReqFile(reqDir)
		if err != nil {
			brokerErrCh <- err
			close(fifoOpened)
			return
		}
		outFIFO := filepath.Join(streamDir, slotID+".out")
		if err := syscall.Mkfifo(outFIFO, 0o600); err != nil {
			brokerErrCh <- err
			close(fifoOpened)
			return
		}
		f, err := os.OpenFile(outFIFO, os.O_WRONLY, 0)
		if err != nil {
			brokerErrCh <- err
			close(fifoOpened)
			return
		}
		brokerErrCh <- nil
		close(fifoOpened)
		<-ctx.Done()
		// Ignore close error during test cancellation cleanup.
		_ = f.Close()
	}()

	go func() {
		<-fifoOpened
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()

	var stdout, stderr bytes.Buffer
	rc := Run(ctx, []string{"--stream", "sleep", "30"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     strings.NewReader(""),
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if err := <-brokerErrCh; err != nil {
		t.Fatalf("fake broker failed: %v", err)
	}
	if rc != 143 {
		t.Fatalf("expected exit 143 on SIGTERM cancel, got %d (stderr=%q)", rc, stderr.String())
	}
	entries, err := os.ReadDir(reqDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected req/ unlinked after cancel, got %d entries err=%v", len(entries), err)
	}
}
