package proxyclient

import (
	"io"
	"net"
	"path/filepath"
	"strings"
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

	// Host side reads full request until EOF, waits >2s (past the teardown deadline), then replies.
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
		time.Sleep(2200 * time.Millisecond)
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
