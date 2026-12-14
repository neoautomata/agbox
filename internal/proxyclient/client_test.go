package proxyclient

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agbox/internal/proxybridge"
)

func connectMuxPair(t *testing.T) (*proxybridge.MuxSession, *proxybridge.MuxSession) {
	t.Helper()
	guestMux := proxybridge.NewMuxSession(8)
	hostMux := proxybridge.NewMuxSession(8)

	go func() {
		buf := make([]byte, 16*1024)
		for {
			n, err := guestMux.ReadRx(buf, 50*time.Millisecond)
			if n > 0 {
				// Ignore FeedTx error after test teardown closes hostMux.
				_ = hostMux.FeedTx(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 16*1024)
		for {
			n, err := hostMux.ReadRx(buf, 50*time.Millisecond)
			if n > 0 {
				// Ignore FeedTx error after test teardown closes guestMux.
				_ = guestMux.FeedTx(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	return guestMux, hostMux
}

func TestForwardTCPToMuxBidirectional(t *testing.T) {
	guestMux, hostMux := connectMuxPair(t)
	defer guestMux.Close()
	defer hostMux.Close()

	// Host side echoes every accepted stream.
	go func() {
		for {
			st, err := hostMux.AcceptStream()
			if err != nil {
				return
			}
			go func(s *proxybridge.MuxStream) {
				defer func() {
					// Ignore close error on test echo stream teardown.
					_ = s.Close()
				}()
				// Ignore copy error because peer EOF ends the echo stream.
				_, _ = io.Copy(s, s)
			}(st)
		}
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() {
		// Ignore close error on test listener teardown.
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go forwardTCPToMux(c, guestMux)
		}
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() {
		// Ignore close error on test client connection teardown.
		_ = conn.Close()
	}()
	tc := conn.(*net.TCPConn)
	payload := strings.Repeat("tcp-to-mux-payload-", 500)
	if _, err := io.WriteString(tc, payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := tc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(tc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestForwardTCPToMuxHalfCloseSlowServer(t *testing.T) {
	guestMux, hostMux := connectMuxPair(t)
	defer guestMux.Close()
	defer hostMux.Close()

	// Host side reads full request until EOF, waits past the 25ms teardown deadline, then replies.
	go func() {
		st, err := hostMux.AcceptStream()
		if err != nil {
			return
		}
		defer func() {
			// Ignore close error on test slow server stream teardown.
			_ = st.Close()
		}()
		req, err := io.ReadAll(st)
		if err != nil {
			return
		}
		time.Sleep(75 * time.Millisecond)
		// Ignore write error if the test timed out early.
		_, _ = io.WriteString(st, "slow-reply:"+string(req))
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() {
		// Ignore close error on test listener teardown.
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go forwardTCPToMuxWithDeadline(c, guestMux, 25*time.Millisecond)
		}
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() {
		// Ignore close error on test client connection teardown.
		_ = conn.Close()
	}()
	tc := conn.(*net.TCPConn)
	if _, err := io.WriteString(tc, "request-after-half-close"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	// Half-close the write side immediately. The slow server response must not be cut off at 2s.
	if err := tc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if err := tc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	got, err := io.ReadAll(tc)
	if err != nil {
		t.Fatalf("ReadAll after client half-close failed: %v", err)
	}
	if string(got) != "slow-reply:request-after-half-close" {
		t.Fatalf("unexpected slow server response: %q", string(got))
	}
}

func TestRunMainAndRunMissingBridgeDir(t *testing.T) {
	if code := RunMain([]string{"-invalid-flag"}); code != 2 {
		t.Fatalf("expected exit code 2 for invalid flag, got %d", code)
	}
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	if err := Run("127.0.0.1:0", missingDir); err == nil {
		t.Fatal("expected error when bridge mux files do not exist")
	}
}

func TestRunEndToEndWithFIFOs(t *testing.T) {
	if code := RunMain([]string{"-invalid-flag"}); code != 2 {
		t.Fatalf("RunMain(-invalid-flag) = %d, want 2", code)
	}
	if code := RunMain([]string{"stray-positional-arg"}); code != 2 {
		t.Fatalf("RunMain(stray-positional-arg) = %d, want 2", code)
	}

	dir := t.TempDir()
	muxDir := filepath.Join(dir, "mux")
	if err := os.MkdirAll(muxDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	txPath := filepath.Join(muxDir, "tx")
	rxPath := filepath.Join(muxDir, "rx")
	if err := syscall.Mkfifo(txPath, 0o600); err != nil {
		t.Fatalf("Mkfifo(tx): %v", err)
	}
	if err := syscall.Mkfifo(rxPath, 0o600); err != nil {
		t.Fatalf("Mkfifo(rx): %v", err)
	}

	// Pick an unused loopback TCP port for Run to bind.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	listenAddr := probeLn.Addr().String()
	if err := probeLn.Close(); err != nil {
		t.Fatalf("probe close: %v", err)
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- Run(listenAddr, dir)
	}()

	// Open the peer ends of both FIFOs in matching order to unblock Run.
	txReader, err := os.OpenFile(txPath, os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open tx reader: %v", err)
	}
	defer func() {
		// Ignore close error on test FIFO teardown.
		_ = txReader.Close()
	}()
	rxWriter, err := os.OpenFile(rxPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open rx writer: %v", err)
	}

	hostMux := proxybridge.NewMuxSession(8)
	defer hostMux.Close()

	// Pump tx FIFO -> hostMux and hostMux -> rx FIFO.
	txPumpDone := make(chan struct{})
	go func() {
		defer close(txPumpDone)
		buf := make([]byte, 16*1024)
		for {
			n, rErr := txReader.Read(buf)
			if n > 0 {
				// Ignore FeedTx error after hostMux closes during teardown.
				_ = hostMux.FeedTx(buf[:n])
			}
			if rErr != nil {
				return
			}
		}
	}()
	rxPumpDone := make(chan struct{})
	go func() {
		defer close(rxPumpDone)
		buf := make([]byte, 16*1024)
		for {
			n, rErr := hostMux.ReadRx(buf, 50*time.Millisecond)
			if n > 0 {
				if _, wErr := rxWriter.Write(buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	// Host mux accepts one stream and echoes it back.
	go func() {
		for {
			st, aErr := hostMux.AcceptStream()
			if aErr != nil {
				return
			}
			go func(s *proxybridge.MuxStream) {
				defer func() {
					// Ignore close error on test echo stream teardown.
					_ = s.Close()
				}()
				// Ignore copy error because peer EOF ends the echo stream.
				_, _ = io.Copy(s, s)
			}(st)
		}
	}()

	// Wait for Run to bind listenAddr and dial it.
	var conn net.Conn
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, err = net.DialTimeout("tcp", listenAddr, 100*time.Millisecond)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Run did not start listening on %s: %v", listenAddr, err)
		}
		time.Sleep(15 * time.Millisecond)
	}
	defer func() {
		// Ignore close error on test client connection teardown.
		_ = conn.Close()
	}()

	tc := conn.(*net.TCPConn)
	payload := strings.Repeat("fifo-end-to-end-", 128)
	if _, err := io.WriteString(tc, payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := tc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(tc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}

	// Close hostMux and rxWriter to trigger EOF shutdown in Run.
	hostMux.Close()
	<-rxPumpDone
	if err := rxWriter.Close(); err != nil {
		t.Fatalf("close rxWriter: %v", err)
	}

	select {
	case runErr := <-runErrCh:
		if runErr == nil || !strings.Contains(runErr.Error(), "proxy bridge closed") {
			t.Fatalf("Run returned %v, want proxy bridge closed error", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit after rx FIFO closed")
	}
	<-txPumpDone
}
