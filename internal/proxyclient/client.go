// Package proxyclient implements the lightweight, stateless guest-side TCP-to-FUSE
// forwarder (agbox-proxy) that listens on 127.0.0.1:18080 inside the microVM and
// multiplexes connections over /home/agent/.agbox-proxy/mux/{tx,rx}.
package proxyclient

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"agbox/internal/proxybridge"
)

// muxPumpBufSize fits multiple full 64 KiB mux frames (65,545 bytes each) in one
// FUSE read or write call so frames do not split across round-trips.
const muxPumpBufSize = 256 * 1024

var tcpCopyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 64*1024)
		return &buf
	},
}

// RunMain is the entrypoint for the guest-side agbox-proxy binary.
func RunMain(args []string) int {
	fsFlags := flag.NewFlagSet("agbox-proxy", flag.ContinueOnError)
	fsFlags.SetOutput(os.Stderr)
	listenAddr := fsFlags.String("listen", proxybridge.DefaultGuestListenAddr, "Guest loopback listen address")
	bridgeDir := fsFlags.String("bridge-dir", proxybridge.GuestMountPath, "Proxy FUSE bridge directory")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if fsFlags.NArg() > 0 {
		// Ignore stderr write error because the process exits with status 2 immediately.
		_, _ = fmt.Fprintln(os.Stderr, "agbox-proxy: unexpected positional arguments")
		return 2
	}
	if err := Run(*listenAddr, *bridgeDir); err != nil {
		// Ignore stderr write error because the process exits with status 1 immediately.
		_, _ = fmt.Fprintf(os.Stderr, "agbox-proxy: %v\n", err)
		return 1
	}
	return 0
}

// Run opens mux/tx and mux/rx, listens on listenAddr, and forwards guest TCP connections
// through the host-enforced proxy bridge until interrupted or the FUSE bridge disconnects.
func Run(listenAddr, bridgeDir string) error {
	txPath := filepath.Join(bridgeDir, "mux", "tx")
	rxPath := filepath.Join(bridgeDir, "mux", "rx")

	txFile, err := os.OpenFile(txPath, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", txPath, err)
	}
	defer func() {
		// Ignore close error on proxy client shutdown.
		_ = txFile.Close()
	}()

	rxFile, err := os.OpenFile(rxPath, os.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", rxPath, err)
	}
	defer func() {
		// Ignore close error on proxy client shutdown.
		_ = rxFile.Close()
	}()

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	defer func() {
		// Ignore close error on listener shutdown.
		_ = ln.Close()
	}()

	sess := proxybridge.NewMuxSession(128)
	defer sess.Close()

	errCh := make(chan error, 3)

	// Pump outbound mux frames to FUSE mux/tx without idle keepalives.
	go func() {
		buf := make([]byte, muxPumpBufSize)
		for {
			n, rErr := sess.ReadRx(buf, -1)
			if n > 0 {
				if _, wErr := txFile.Write(buf[:n]); wErr != nil {
					errCh <- fmt.Errorf("write mux/tx: %w", wErr)
					return
				}
			}
			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					errCh <- nil
				} else {
					errCh <- rErr
				}
				return
			}
		}
	}()

	// Pump inbound FUSE mux/rx frames into mux session.
	go func() {
		buf := make([]byte, muxPumpBufSize)
		for {
			n, rErr := rxFile.Read(buf)
			if n > 0 {
				if fErr := sess.FeedTx(buf[:n]); fErr != nil {
					errCh <- fmt.Errorf("parse mux/rx: %w", fErr)
					return
				}
			}
			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					errCh <- errors.New("proxy bridge closed")
				} else {
					errCh <- fmt.Errorf("read mux/rx: %w", rErr)
				}
				return
			}
		}
	}()

	// Accept guest TCP connections and forward each onto one multiplexed stream.
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				if errors.Is(aErr, net.ErrClosed) {
					errCh <- nil
				} else {
					errCh <- fmt.Errorf("accept %s: %w", listenAddr, aErr)
				}
				return
			}
			go forwardTCPToMux(conn, sess)
		}
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	select {
	case <-sigCh:
		return nil
	case err := <-errCh:
		return err
	}
}

const defaultTeardownDeadline = 2 * time.Second

func forwardTCPToMux(conn net.Conn, sess *proxybridge.MuxSession) {
	forwardTCPToMuxWithDeadline(conn, sess, defaultTeardownDeadline)
}

func forwardTCPToMuxWithDeadline(conn net.Conn, sess *proxybridge.MuxSession, teardownDeadline time.Duration) {
	defer func() {
		// Ignore close error on connection teardown.
		_ = conn.Close()
	}()
	st, err := sess.OpenStream()
	if err != nil {
		return
	}
	defer func() {
		// Ignore close error on mux stream teardown.
		_ = st.Close()
	}()

	c2sDone := make(chan struct{})
	s2cDone := make(chan struct{})
	go func() {
		defer close(c2sDone)
		bufPtr := tcpCopyBufPool.Get().(*[]byte)
		defer tcpCopyBufPool.Put(bufPtr)
		// Ignore copy error because peer shutdown or reset ends the stream.
		_, _ = io.CopyBuffer(st, conn, *bufPtr)
		// Ignore CloseWrite error because the mux stream may already be closed.
		_ = st.CloseWrite()
	}()
	go func() {
		defer close(s2cDone)
		bufPtr := tcpCopyBufPool.Get().(*[]byte)
		defer tcpCopyBufPool.Put(bufPtr)
		// Ignore copy error because peer shutdown or reset ends the stream.
		_, _ = io.CopyBuffer(conn, st, *bufPtr)
		if tc, ok := conn.(*net.TCPConn); ok {
			// Ignore CloseWrite error because the TCP peer may already be closed.
			_ = tc.CloseWrite()
		}
	}()
	// Wait for server-to-client to finish before setting a teardown deadline on conn,
	// so a client half-close does not abort a slow upstream or reviewed response.
	<-s2cDone
	// Ignore deadline error because conn may already be closed.
	_ = conn.SetDeadline(time.Now().Add(teardownDeadline))
	<-c2sDone
}
