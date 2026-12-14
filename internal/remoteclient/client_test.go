package remoteclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agbox/internal/remoteproto"

	"golang.org/x/sys/unix"
)

func TestParseArgsAndStdinGuards(t *testing.T) {
	// Stops parsing at first positional arg so flags after executable pass through.
	p, err := parseArgs([]string{"--cwd", "/srv/app", "--timeout", "45s", "ls", "-la", "--color=never"})
	if err != nil {
		t.Fatalf("parseArgs failed: %v", err)
	}
	if p.CWD != "/srv/app" || p.ExecTimeoutSec != 45 || p.Executable != "ls" || len(p.Args) != 2 {
		t.Fatalf("unexpected parsed args: %+v", p)
	}

	// Conflicting --stdin and --stdin-file rejected.
	if _, err := parseArgs([]string{"--stdin", "--stdin-file", "/tmp/x", "cat"}); err == nil {
		t.Fatal("expected conflict error for --stdin + --stdin-file")
	}

	// --stdin on TTY rejected with exit 2.
	var stdout, stderr bytes.Buffer
	rc := Run(context.Background(), []string{"--stdin", "cat"}, RunOptions{
		BridgeDir: t.TempDir(),
		Stdin:     strings.NewReader("data"),
		Stdout:    &stdout,
		Stderr:    &stderr,
		IsTTY:     func() bool { return true },
	})
	if rc != remoteproto.LocalErrorExitCode {
		t.Fatalf("expected exit %d for --stdin on TTY, got %d (stderr=%s)", remoteproto.LocalErrorExitCode, rc, stderr.String())
	}

	// Stdin overflow fails closed with exit 2 (never truncates).
	stderr.Reset()
	rc = Run(context.Background(), []string{"--stdin", "cat"}, RunOptions{
		BridgeDir: t.TempDir(),
		Stdin:     bytes.NewReader(make([]byte, remoteproto.MaxStdinBytes+1)),
		Stdout:    &stdout,
		Stderr:    &stderr,
		IsTTY:     func() bool { return false },
	})
	if rc != remoteproto.LocalErrorExitCode || !strings.Contains(stderr.String(), "exceeds") {
		t.Fatalf("expected exit 2 overflow error, got rc=%d stderr=%q", rc, stderr.String())
	}

	// --help exits 0 and prints usage text including signal exit codes.
	stdout.Reset()
	stderr.Reset()
	rc = Run(context.Background(), []string{"--help"}, RunOptions{
		Stdin:  blockingReader{},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if rc != 0 || !strings.Contains(stdout.String(), "Usage: agbox-remote") || !strings.Contains(stdout.String(), "130") || !strings.Contains(stdout.String(), "143") {
		t.Fatalf("expected help exit 0 with signal codes, got rc=%d out=%q", rc, stdout.String())
	}

	// NUL bytes in executable, args, and cwd fail locally with exit 2.
	for _, badArgs := range [][]string{
		{"ls\x00x"},
		{"ls", "a\x00b"},
		{"--cwd", "/srv\x00x", "ls"},
	} {
		stderr.Reset()
		rc = Run(context.Background(), badArgs, RunOptions{
			BridgeDir: t.TempDir(),
			Stdin:     blockingReader{},
			Stdout:    &stdout,
			Stderr:    &stderr,
		})
		if rc != remoteproto.LocalErrorExitCode {
			t.Errorf("expected exit 2 for NUL byte args %q, got %d", badArgs, rc)
		}
	}

	// '--' passes an executable starting with '-'.
	pDash, err := parseArgs([]string{"--", "-dash-exe", "--flag"})
	if err != nil || pDash.Executable != "-dash-exe" || len(pDash.Args) != 1 || pDash.Args[0] != "--flag" {
		t.Fatalf("expected '--' to accept -dash-exe, got p=%+v err=%v", pDash, err)
	}

	// --stdin-file rejects missing path, directory, and >256 KiB files with exit 2.
	tmp := t.TempDir()
	bigFile := filepath.Join(tmp, "big.bin")
	if err := os.WriteFile(bigFile, make([]byte, remoteproto.MaxStdinBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(tmp, "missing"), tmp, bigFile} {
		stderr.Reset()
		rc = Run(context.Background(), []string{"--stdin-file", path, "cat"}, RunOptions{
			BridgeDir: tmp,
			Stdin:     blockingReader{},
			Stdout:    &stdout,
			Stderr:    &stderr,
		})
		if rc != remoteproto.LocalErrorExitCode {
			t.Errorf("expected exit 2 for --stdin-file %q, got rc=%d stderr=%q", path, rc, stderr.String())
		}
	}

	// Serialized request > 512 KiB rejected locally with exit 2.
	stderr.Reset()
	hugeArg := strings.Repeat("a", remoteproto.MaxBridgeReqBytes)
	rc = Run(context.Background(), []string{"echo", hugeArg}, RunOptions{
		BridgeDir: tmp,
		Stdin:     blockingReader{},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if rc != remoteproto.LocalErrorExitCode || !strings.Contains(stderr.String(), "serialized request exceeds") {
		t.Fatalf("expected exit 2 for >512 KiB request, got rc=%d stderr=%q", rc, stderr.String())
	}

	// Unwritable or missing bridge directory returns uniform exit 126.
	stderr.Reset()
	rc = Run(context.Background(), []string{"uname"}, RunOptions{
		BridgeDir: filepath.Join(tmp, "no-such-bridge"),
		Stdin:     blockingReader{},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if rc != remoteproto.DenyExitCode || !strings.Contains(stderr.String(), remoteproto.DenyErrorMessage) {
		t.Fatalf("expected uniform deny exit 126 for missing bridge dir, got rc=%d stderr=%q", rc, stderr.String())
	}
}

type blockingReader struct{}

func (blockingReader) Read([]byte) (int, error) {
	panic("stdin must not be read when --stdin is omitted")
}

func TestRunAgainstFakeBridgeDir(t *testing.T) {
	bridgeDir := t.TempDir()
	for _, sub := range []string{"req", "done", "resp"} {
		if err := os.Mkdir(filepath.Join(bridgeDir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Responder goroutine watches req/ and populates resp/ + done/.
	stop := make(chan struct{})
	respErrCh := make(chan error, 16)
	doneResponder := make(chan struct{})
	go func() {
		defer close(doneResponder)
		for {
			select {
			case <-stop:
				return
			default:
			}
			// Ignore transient polling read errors while waiting for request entries.
			entries, err := os.ReadDir(filepath.Join(bridgeDir, "req"))
			if err != nil {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			for _, e := range entries {
				id := e.Name()
				donePath := filepath.Join(bridgeDir, "done", id)
				if _, err := os.Stat(donePath); err == nil {
					continue
				}
				rawReq, err := os.ReadFile(filepath.Join(bridgeDir, "req", id))
				if err != nil || len(rawReq) == 0 {
					continue
				}
				var greq remoteproto.GuestRequest
				if err := json.Unmarshal(rawReq, &greq); err != nil {
					continue
				}
				var resp remoteproto.ExecResponse
				switch greq.Executable {
				case "okcmd":
					resp = remoteproto.ExecResponse{
						ReqID:         id,
						Status:        remoteproto.StatusCompleted,
						ExitCode:      0,
						StdoutB64:     base64.StdEncoding.EncodeToString([]byte("out-ok\n")),
						RedactedCount: 1,
					}
				case "echostdin":
					resp = remoteproto.ExecResponse{
						ReqID:     id,
						Status:    remoteproto.StatusCompleted,
						ExitCode:  0,
						StdoutB64: greq.StdinB64,
					}
				case "trailercmd":
					resp = remoteproto.ExecResponse{
						ReqID:           id,
						Status:          remoteproto.StatusCompleted,
						ExitCode:        42,
						StderrB64:       base64.StdEncoding.EncodeToString([]byte("err-body\n")),
						StdoutTruncated: true,
						StderrTruncated: true,
						DroppedOutput:   true,
					}
				case "timeoutcmd":
					resp = remoteproto.ExecResponse{
						ReqID:           id,
						Status:          remoteproto.StatusTimeout,
						ExitCode:        remoteproto.TimeoutExitCode,
						TimeoutSec:      5,
						StdoutTruncated: true,
						StderrTruncated: true,
						RedactedCount:   2,
						DroppedOutput:   true,
					}
				case "badjsonresp":
					if err := os.WriteFile(filepath.Join(bridgeDir, "resp", id), []byte("{corrupt"), 0o400); err != nil {
						respErrCh <- fmt.Errorf("write corrupt resp: %w", err)
						continue
					}
					if err := os.WriteFile(donePath, nil, 0o400); err != nil {
						respErrCh <- fmt.Errorf("write done marker: %w", err)
					}
					continue
				default:
					resp = remoteproto.DeniedResponse(id, "use staging")
				}
				rawResp, err := json.Marshal(resp)
				if err != nil {
					respErrCh <- fmt.Errorf("marshal resp for %s: %w", id, err)
					continue
				}
				if err := os.WriteFile(filepath.Join(bridgeDir, "resp", id), rawResp, 0o400); err != nil {
					respErrCh <- fmt.Errorf("write resp for %s: %w", id, err)
					continue
				}
				if err := os.WriteFile(donePath, nil, 0o400); err != nil {
					respErrCh <- fmt.Errorf("write done for %s: %w", id, err)
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	defer func() {
		close(stop)
		<-doneResponder
		close(respErrCh)
		for rErr := range respErrCh {
			t.Errorf("fake bridge responder error: %v", rErr)
		}
	}()

	var stdout, stderr bytes.Buffer
	rc := Run(context.Background(), []string{"okcmd", "--flag"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     blockingReader{},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if rc != 0 || stdout.String() != "out-ok\n" || !strings.Contains(stderr.String(), "the host broker redacted 1 secret pattern(s)") {
		t.Fatalf("unexpected okcmd result: rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	rc = Run(context.Background(), []string{"timeoutcmd"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     blockingReader{},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if rc != remoteproto.TimeoutExitCode ||
		!strings.Contains(stderr.String(), "timed out after 5s") ||
		!strings.Contains(stderr.String(), "the remote daemon truncated stdout") ||
		!strings.Contains(stderr.String(), "the remote daemon truncated stderr") ||
		!strings.Contains(stderr.String(), "the host broker redacted 2 secret pattern(s)") ||
		!strings.Contains(stderr.String(), "the operator dropped command output") {
		t.Fatalf("unexpected timeoutcmd result: rc=%d stderr=%q", rc, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	rc = Run(context.Background(), []string{"badcmd"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     blockingReader{},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if rc != remoteproto.DenyExitCode || !strings.Contains(stderr.String(), "operator note: use staging") {
		t.Fatalf("unexpected denied result: rc=%d stderr=%q", rc, stderr.String())
	}

	// Corrupt JSON response fails closed with uniform exit 126.
	stdout.Reset()
	stderr.Reset()
	rc = Run(context.Background(), []string{"badjsonresp"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     blockingReader{},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if rc != remoteproto.DenyExitCode || !strings.Contains(stderr.String(), remoteproto.DenyErrorMessage) {
		t.Fatalf("expected deny exit 126 for corrupt resp JSON, got rc=%d stderr=%q", rc, stderr.String())
	}

	// Verify req/<id> is unlinked after Run completes.
	leftover, err := os.ReadDir(filepath.Join(bridgeDir, "req"))
	if err != nil || len(leftover) != 0 {
		t.Fatalf("expected 0 leftover req entries after Run, got %d err=%v", len(leftover), err)
	}

	// Valid piped --stdin and valid --stdin-file deliver exact payload.
	stdout.Reset()
	stderr.Reset()
	rc = Run(context.Background(), []string{"--stdin", "echostdin"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     strings.NewReader("piped-payload"),
		Stdout:    &stdout,
		Stderr:    &stderr,
		IsTTY:     func() bool { return false },
	})
	if rc != 0 || stdout.String() != "piped-payload" {
		t.Fatalf("expected piped stdin round-trip, got rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}

	inFile := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(inFile, []byte("file-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	rc = Run(context.Background(), []string{"--stdin-file", inFile, "echostdin"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     blockingReader{},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if rc != 0 || stdout.String() != "file-payload" {
		t.Fatalf("expected --stdin-file round-trip, got rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}

	// Non-zero exit code, stderr forwarding, active-voice truncation notes, and dropped output trailer.
	stdout.Reset()
	stderr.Reset()
	rc = Run(context.Background(), []string{"trailercmd"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     blockingReader{},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	errText := stderr.String()
	if rc != 42 || !strings.Contains(errText, "err-body\n") ||
		!strings.Contains(errText, "the remote daemon truncated stdout") ||
		!strings.Contains(errText, "the remote daemon truncated stderr") ||
		!strings.Contains(errText, "the operator dropped command output") {
		t.Fatalf("unexpected trailercmd result: rc=%d stderr=%q", rc, errText)
	}
}

func TestSignalExitCodesAndInterruptDuringWaitAndStdin(t *testing.T) {
	bridgeDir := t.TempDir()
	for _, sub := range []string{"req", "done", "resp"} {
		if err := os.Mkdir(filepath.Join(bridgeDir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Test SIGINT (130) and SIGTERM (143) while waiting on done/ unlink req/<id>.
	for _, tc := range []struct {
		name     string
		sig      syscall.Signal
		wantCode int
	}{
		{"sigint", syscall.SIGINT, 130},
		{"sigterm", syscall.SIGTERM, 143},
	} {
		t.Run(tc.name+"_wait", func(t *testing.T) {
			ctx, cancelSig := WithSignalCancel(context.Background(), tc.sig)
			go func() {
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					// Ignore transient polling read errors while waiting for the slot file.
					entries, err := os.ReadDir(filepath.Join(bridgeDir, "req"))
					if err == nil && len(entries) > 0 {
						cancelSig()
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
				cancelSig()
			}()
			var stdout, stderr bytes.Buffer
			rc := Run(ctx, []string{"slowcmd"}, RunOptions{
				BridgeDir: bridgeDir,
				Stdin:     blockingReader{},
				Stdout:    &stdout,
				Stderr:    &stderr,
			})
			if rc != tc.wantCode {
				t.Fatalf("expected exit %d on %s, got %d", tc.wantCode, tc.name, rc)
			}
			entries, err := os.ReadDir(filepath.Join(bridgeDir, "req"))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("expected req/<id> unlinked on %s cancel, got %d remaining", tc.name, len(entries))
			}
		})
	}

	// Signal interrupts blocked --stdin read on an open os.Pipe immediately.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		// Ignore close error on test pipe cleanup.
		_ = pr.Close()
	}()
	defer func() {
		// Ignore close error on test pipe cleanup.
		_ = pw.Close()
	}()

	ctx, cancelSig := WithSignalCancel(context.Background(), syscall.SIGINT)
	go func() {
		time.Sleep(60 * time.Millisecond)
		cancelSig()
	}()
	var stdout, stderr bytes.Buffer
	start := time.Now()
	rc := Run(ctx, []string{"--stdin", "cat"}, RunOptions{
		BridgeDir: bridgeDir,
		Stdin:     pr,
		Stdout:    &stdout,
		Stderr:    &stderr,
		IsTTY:     func() bool { return false },
	})
	if rc != 130 {
		t.Fatalf("expected exit 130 when SIGINT interrupts open --stdin pipe, got %d", rc)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("stdin interrupt took too long: %v", time.Since(start))
	}
}

func TestParseArgsTable(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
		check   func(t *testing.T, p parsedArgs)
	}{
		{
			name: "equals_flags_and_reason",
			args: []string{"--cwd=/srv/app", "--exec-timeout=30s", "--reason=deploy check", "--stdin-file=/tmp/in", "git", "status"},
			check: func(t *testing.T, p parsedArgs) {
				if p.CWD != "/srv/app" || p.ExecTimeoutSec != 30 || p.Reason != "deploy check" || p.StdinFile != "/tmp/in" || p.Executable != "git" || len(p.Args) != 1 || p.Args[0] != "status" {
					t.Fatalf("unexpected parsed args: %+v", p)
				}
			},
		},
		{
			name: "subsecond_timeout_clamps_to_1",
			args: []string{"--exec-timeout", "250ms", "uname"},
			check: func(t *testing.T, p parsedArgs) {
				if p.ExecTimeoutSec != 1 {
					t.Fatalf("expected timeout clamp to 1s, got %d", p.ExecTimeoutSec)
				}
			},
		},
		{
			name: "max_timeout_boundary_allowed",
			args: []string{"--exec-timeout", "24h", "uname"},
			check: func(t *testing.T, p parsedArgs) {
				if p.ExecTimeoutSec != 86400 {
					t.Fatalf("expected 86400s, got %d", p.ExecTimeoutSec)
				}
			},
		},
		{
			name:    "timeout_exceeds_24h_rejected",
			args:    []string{"--exec-timeout", "25h", "uname"},
			wantErr: "exceeds maximum",
		},
		{
			name:    "timeout_invalid",
			args:    []string{"--timeout", "not-a-dur", "uname"},
			wantErr: "invalid duration",
		},
		{
			name: "dash_executable_without_separator",
			args: []string{"-", "arg1"},
			check: func(t *testing.T, p parsedArgs) {
				if p.Executable != "-" || len(p.Args) != 1 || p.Args[0] != "arg1" {
					t.Fatalf("unexpected dash executable parse: %+v", p)
				}
			},
		},
		{
			name: "short_help",
			args: []string{"-h"},
			check: func(t *testing.T, p parsedArgs) {
				if !p.ShowHelp {
					t.Fatal("expected ShowHelp=true")
				}
			},
		},
		{
			name:    "empty_args",
			args:    nil,
			wantErr: "missing <EXECUTABLE>",
		},
		{
			name:    "double_dash_missing_exec",
			args:    []string{"--"},
			wantErr: "missing <EXECUTABLE>",
		},
		{
			name:    "empty_executable",
			args:    []string{""},
			wantErr: "executable must not be empty",
		},
		{
			name:    "unknown_option",
			args:    []string{"--unknown", "ls"},
			wantErr: "unknown option",
		},
		{
			name:    "missing_cwd_value",
			args:    []string{"--cwd"},
			wantErr: "--cwd requires a value",
		},
		{
			name:    "missing_timeout_value",
			args:    []string{"--exec-timeout"},
			wantErr: "--exec-timeout requires a value",
		},
		{
			name:    "missing_reason_value",
			args:    []string{"--reason"},
			wantErr: "--reason requires a value",
		},
		{
			name:    "missing_stdin_file_value",
			args:    []string{"--stdin-file"},
			wantErr: "--stdin-file requires a value",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parseArgs(tc.args)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.check != nil {
				tc.check(t, p)
			}
		})
	}
}

func TestStdinFileRejectsFIFOWithoutHanging(t *testing.T) {
	tmp := t.TempDir()
	fifoPath := filepath.Join(tmp, "input.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo failed: %v", err)
	}
	var stdout, stderr bytes.Buffer
	start := time.Now()
	rc := Run(context.Background(), []string{"--stdin-file", fifoPath, "cat"}, RunOptions{
		BridgeDir: tmp,
		Stdin:     blockingReader{},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if rc != remoteproto.LocalErrorExitCode {
		t.Fatalf("expected exit %d for FIFO --stdin-file, got %d stderr=%q", remoteproto.LocalErrorExitCode, rc, stderr.String())
	}
	if !strings.Contains(stderr.String(), "must be a regular file") {
		t.Fatalf("expected regular-file rejection message, got %q", stderr.String())
	}
	if time.Since(start) > time.Second {
		t.Fatalf("FIFO rejection took too long: %v", time.Since(start))
	}
}

func TestReadFileBoundedPollNVALAndMultiChunkPipe(t *testing.T) {
	// Closed fd triggers POLLNVAL and returns EBADF instead of silent EOF.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	closedFD := int(pr.Fd())
	if err := pr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := pw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readFileBoundedWithContext(context.Background(), closedFD, 1024); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("expected EBADF on closed fd POLLNVAL, got %v", err)
	}

	// Multi-chunk read from a real os.Pipe reads all chunks cleanly.
	pr2, pw2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		// Ignore close error on test pipe cleanup.
		_ = pr2.Close()
	}()
	payload := bytes.Repeat([]byte("chunk-data-0123456789"), 1024) // > 20 KiB (> 8192 chunk size)
	writeErrCh := make(chan error, 1)
	go func() {
		half := len(payload) / 2
		if _, wErr := pw2.Write(payload[:half]); wErr != nil {
			writeErrCh <- wErr
			// Ignore close error because the write error takes precedence.
			_ = pw2.Close()
			return
		}
		time.Sleep(15 * time.Millisecond)
		if _, wErr := pw2.Write(payload[half:]); wErr != nil {
			writeErrCh <- wErr
			// Ignore close error because the write error takes precedence.
			_ = pw2.Close()
			return
		}
		writeErrCh <- pw2.Close()
	}()
	got, err := readBoundedWithContext(context.Background(), pr2, int64(len(payload)+10))
	if wErr := <-writeErrCh; wErr != nil {
		t.Fatalf("pipe writer error: %v", wErr)
	}
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("expected %d bytes from multi-chunk pipe, got %d err=%v", len(payload), len(got), err)
	}
}

func TestIsStdinTerminalAndCancelExitCode(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		// Ignore close error on test pipe cleanup.
		_ = pr.Close()
	}()
	defer func() {
		// Ignore close error on test pipe cleanup.
		_ = pw.Close()
	}()
	if isStdinTerminal(pr) {
		t.Fatal("expected os.Pipe reader not to report TTY")
	}
	if isStdinTerminal(strings.NewReader("abc")) {
		t.Fatal("expected non-file reader not to report TTY")
	}
	var nilFile *os.File
	if isStdinTerminal(nilFile) {
		t.Fatal("expected nil *os.File not to report TTY")
	}

	ctxHUP, cancelHUP := WithSignalCancel(context.Background(), syscall.SIGHUP)
	cancelHUP()
	if code := cancelExitCode(ctxHUP); code != 129 {
		t.Fatalf("expected SIGHUP exit code 129, got %d", code)
	}
	if !errors.Is(context.Cause(ctxHUP), context.Canceled) {
		t.Fatalf("expected signalError to unwrap to context.Canceled, got %v", context.Cause(ctxHUP))
	}
	if !strings.Contains(context.Cause(ctxHUP).Error(), "signal 1 stopped the client") {
		t.Fatalf("unexpected signalError string: %q", context.Cause(ctxHUP).Error())
	}

	plainCtx, plainCancel := context.WithCancel(context.Background())
	plainCancel()
	if code := cancelExitCode(plainCtx); code != 130 {
		t.Fatalf("expected plain cancel exit code 130, got %d", code)
	}
}

func TestReadRespAndCloseSizeLimit(t *testing.T) {
	tmp := t.TempDir()
	overPath := filepath.Join(tmp, "over.json")
	if err := os.WriteFile(overPath, make([]byte, remoteproto.PostAuthMaxFrameBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRespAndClose(overPath); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected size-limit error for PostAuthMaxFrameBytes+1, got %v", err)
	}

	exactPath := filepath.Join(tmp, "exact.json")
	exactData := bytes.Repeat([]byte("x"), remoteproto.PostAuthMaxFrameBytes)
	if err := os.WriteFile(exactPath, exactData, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readRespAndClose(exactPath)
	if err != nil || len(got) != remoteproto.PostAuthMaxFrameBytes {
		t.Fatalf("expected exact-limit read to succeed, got len=%d err=%v", len(got), err)
	}
}

func TestEmitResponseValidationAndSanitization(t *testing.T) {
	// Bad base64 in stderr must fail closed BEFORE emitting stdout.
	var stdout, stderr bytes.Buffer
	rc := emitResponse(remoteproto.ExecResponse{
		Status:    remoteproto.StatusCompleted,
		ExitCode:  0,
		StdoutB64: base64.StdEncoding.EncodeToString([]byte("secret-or-partial")),
		StderrB64: "!!!not-base64!!!",
	}, &stdout, &stderr)
	if rc != remoteproto.DenyExitCode || stdout.Len() != 0 || !strings.Contains(stderr.String(), "invalid base64") {
		t.Fatalf("expected fail-closed base64 rejection with empty stdout, got rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}

	// Bad base64 in stdout on completed and timeout statuses fails closed.
	for _, status := range []string{remoteproto.StatusCompleted, remoteproto.StatusTimeout} {
		stdout.Reset()
		stderr.Reset()
		rc = emitResponse(remoteproto.ExecResponse{
			Status:    status,
			StdoutB64: "%%%bad%%%",
		}, &stdout, &stderr)
		if rc != remoteproto.DenyExitCode || stdout.Len() != 0 || !strings.Contains(stderr.String(), "invalid base64") {
			t.Fatalf("status=%s: expected fail-closed stdout base64 rejection, got rc=%d stdout=%q stderr=%q", status, rc, stdout.String(), stderr.String())
		}
	}

	// Bad base64 in stderr on timeout status also fails closed before emitting stdout.
	stdout.Reset()
	stderr.Reset()
	rc = emitResponse(remoteproto.ExecResponse{
		Status:    remoteproto.StatusTimeout,
		StdoutB64: base64.StdEncoding.EncodeToString([]byte("partial")),
		StderrB64: "%%%bad%%%",
	}, &stdout, &stderr)
	if rc != remoteproto.DenyExitCode || stdout.Len() != 0 {
		t.Fatalf("expected fail-closed timeout stderr base64 rejection, got rc=%d stdout=%q", rc, stdout.String())
	}

	// Out-of-bounds exit codes normalize to 1 so 256 never wraps to 0.
	for _, tc := range []struct {
		in   int
		want int
	}{
		{0, 0},
		{255, 255},
		{256, 1},
		{-1, 1},
	} {
		stdout.Reset()
		stderr.Reset()
		rc = emitResponse(remoteproto.ExecResponse{
			Status:   remoteproto.StatusCompleted,
			ExitCode: tc.in,
		}, &stdout, &stderr)
		if rc != tc.want {
			t.Fatalf("exit code %d: expected %d, got %d", tc.in, tc.want, rc)
		}
	}

	// OperatorNote passes through SanitizeLine to strip terminal escapes and newlines.
	stdout.Reset()
	stderr.Reset()
	rc = emitResponse(remoteproto.ExecResponse{
		Status:       remoteproto.StatusDenied,
		OperatorNote: "bad\x1b[31m\nfake",
	}, &stdout, &stderr)
	if rc != remoteproto.DenyExitCode || strings.Contains(stderr.String(), "\x1b") || !strings.Contains(stderr.String(), `\x1b[31m\nfake`) {
		t.Fatalf("expected sanitized OperatorNote, got rc=%d stderr=%q", rc, stderr.String())
	}

	// Timeout without TimeoutSec prints generic timeout message.
	stdout.Reset()
	stderr.Reset()
	rc = emitResponse(remoteproto.ExecResponse{
		Status: remoteproto.StatusTimeout,
	}, &stdout, &stderr)
	if rc != remoteproto.TimeoutExitCode || !strings.Contains(stderr.String(), "agbox-remote: remote command timed out\n") {
		t.Fatalf("unexpected generic timeout output: rc=%d stderr=%q", rc, stderr.String())
	}

	// Unknown status returns uniform deny exit 126.
	stdout.Reset()
	stderr.Reset()
	rc = emitResponse(remoteproto.ExecResponse{Status: "unknown"}, &stdout, &stderr)
	if rc != remoteproto.DenyExitCode || !strings.Contains(stderr.String(), remoteproto.DenyErrorMessage) {
		t.Fatalf("expected uniform deny for unknown status, got rc=%d stderr=%q", rc, stderr.String())
	}
}

func TestRunMainHelperProcess(t *testing.T) {
	if os.Getenv("AGBOX_REMOTE_TEST_HELPER") != "1" {
		return
	}
	var args []string
	for i, a := range os.Args {
		if a == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	os.Exit(RunMain(args))
}

func TestRunMainSubprocessAndSignals(t *testing.T) {
	bridgeDir := t.TempDir()
	for _, sub := range []string{"req", "done", "resp"} {
		if err := os.Mkdir(filepath.Join(bridgeDir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Verify RunMain reads AGBOX_REMOTE_DIR and handles SIGINT (130) and SIGTERM (143).
	for _, tc := range []struct {
		name     string
		sig      syscall.Signal
		wantCode int
	}{
		{"sigint", syscall.SIGINT, 130},
		{"sigterm", syscall.SIGTERM, 143},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestRunMainHelperProcess$", "--", "waitcmd")
			cmd.Env = append(os.Environ(), "AGBOX_REMOTE_TEST_HELPER=1", "AGBOX_REMOTE_DIR="+bridgeDir)
			if err := cmd.Start(); err != nil {
				t.Fatalf("start helper subprocess: %v", err)
			}
			deadline := time.Now().Add(3 * time.Second)
			found := false
			for time.Now().Before(deadline) {
				entries, err := os.ReadDir(filepath.Join(bridgeDir, "req"))
				if err != nil {
					t.Fatal(err)
				}
				if len(entries) > 0 {
					found = true
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !found {
				// Ignore kill error before failing the test.
				_ = cmd.Process.Kill()
				t.Fatal("helper subprocess did not create req slot")
			}
			if err := cmd.Process.Signal(tc.sig); err != nil {
				t.Fatalf("send %s: %v", tc.name, err)
			}
			err := cmd.Wait()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != tc.wantCode {
				t.Fatalf("expected exit %d on %s, got err=%v", tc.wantCode, tc.name, err)
			}
			leftover, err := os.ReadDir(filepath.Join(bridgeDir, "req"))
			if err != nil {
				t.Fatal(err)
			}
			if len(leftover) != 0 {
				t.Fatalf("expected req slot unlinked after %s, got %d remaining", tc.name, len(leftover))
			}
		})
	}

	// Verify RunMain --help exits 0 and prints usage.
	helpCmd := exec.Command(os.Args[0], "-test.run=^TestRunMainHelperProcess$", "--", "--help")
	helpCmd.Env = append(os.Environ(), "AGBOX_REMOTE_TEST_HELPER=1", "AGBOX_REMOTE_DIR="+bridgeDir)
	out, err := helpCmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Usage: agbox-remote") {
		t.Fatalf("expected RunMain --help exit 0, got err=%v out=%q", err, string(out))
	}
}
