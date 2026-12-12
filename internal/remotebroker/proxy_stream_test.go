package remotebroker

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agbox/internal/proxybridge"
	"agbox/internal/remotedaemon"
	"agbox/internal/remoteproto"
)

// fakeStreamBridgeSock implements the Unix remote.sock protocol including streaming frames.
type fakeStreamBridgeSock struct {
	sockPath string
	ln       *net.UnixListener

	mu         sync.Mutex
	conn       *net.UnixConn
	writeMu    sync.Mutex
	attachedCh chan struct{}
	closed     bool

	respCh        chan remoteproto.BridgeMessage
	streamStartCh chan remoteproto.BridgeMessage
	streamOutCh   chan remoteproto.BridgeMessage
	streamExitCh  chan remoteproto.BridgeMessage
}

func newFakeStreamBridgeSock(t *testing.T, dir string) *fakeStreamBridgeSock {
	t.Helper()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "remote.sock")
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		closeIgnoreTestErr(ln)
		t.Fatal(err)
	}
	fb := &fakeStreamBridgeSock{
		sockPath:      sockPath,
		ln:            ln,
		attachedCh:    make(chan struct{}, 4),
		respCh:        make(chan remoteproto.BridgeMessage, 8),
		streamStartCh: make(chan remoteproto.BridgeMessage, 8),
		streamOutCh:   make(chan remoteproto.BridgeMessage, 64),
		streamExitCh:  make(chan remoteproto.BridgeMessage, 8),
	}
	go fb.acceptLoop()
	t.Cleanup(fb.Close)
	return fb
}

func (fb *fakeStreamBridgeSock) acceptLoop() {
	for {
		conn, err := fb.ln.AcceptUnix()
		if err != nil {
			return
		}
		go fb.handleConn(conn)
	}
}

func (fb *fakeStreamBridgeSock) handleConn(conn *net.UnixConn) {
	defer closeIgnoreTestErr(conn)
	typ, payload, _, err := remoteproto.ReadFrame(conn, 4096)
	if err != nil || typ != "bridge" {
		return
	}
	var msg remoteproto.BridgeMessage
	if err := remoteproto.DecodeStrict(payload, &msg); err != nil {
		return
	}
	if msg.Op != "attach" {
		return
	}
	fb.mu.Lock()
	if fb.closed || fb.conn != nil {
		fb.mu.Unlock()
		return
	}
	fb.conn = conn
	fb.mu.Unlock()

	if _, err := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{Op: "attach_ok"}, 4096); err != nil {
		fb.detach(conn)
		return
	}
	select {
	case fb.attachedCh <- struct{}{}:
	default:
	}

	for {
		typ, payload, _, err := remoteproto.ReadFrame(conn, remoteproto.PostAuthMaxFrameBytes)
		if err != nil || typ != "bridge" {
			fb.detach(conn)
			return
		}
		var bmsg remoteproto.BridgeMessage
		if err := remoteproto.DecodeStrict(payload, &bmsg); err != nil {
			fb.detach(conn)
			return
		}
		switch bmsg.Op {
		case "resp":
			fb.respCh <- bmsg
		case "stream_start":
			fb.streamStartCh <- bmsg
		case "stream_stdout", "stream_stderr":
			fb.streamOutCh <- bmsg
		case "stream_exit":
			fb.streamExitCh <- bmsg
		}
	}
}

func (fb *fakeStreamBridgeSock) detach(conn *net.UnixConn) {
	fb.mu.Lock()
	if fb.conn == conn {
		fb.conn = nil
	}
	fb.mu.Unlock()
}

func (fb *fakeStreamBridgeSock) SendRequest(t *testing.T, slotID string, req remoteproto.GuestRequest) {
	t.Helper()
	fb.mu.Lock()
	conn := fb.conn
	fb.mu.Unlock()
	if conn == nil {
		t.Fatal("fakeStreamBridgeSock: not attached")
	}
	fb.writeMu.Lock()
	defer fb.writeMu.Unlock()
	if _, err := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
		Op:      "req",
		SlotID:  slotID,
		Request: &req,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatalf("send req: %v", err)
	}
}

func (fb *fakeStreamBridgeSock) Close() {
	fb.mu.Lock()
	fb.closed = true
	conn := fb.conn
	fb.conn = nil
	fb.mu.Unlock()
	if conn != nil {
		closeIgnoreTestErr(conn)
	}
	closeIgnoreTestErr(fb.ln)
}

func TestProxyOnlyBrokerLiveBridgeApproveDenyBurstAndDetach(t *testing.T) {
	t.Parallel()

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := fmt.Fprintf(w, "ok:%s", r.URL.Path); err != nil {
			t.Errorf("write upstream response: %v", err)
		}
	}))
	defer upSrv.Close()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "proxy.sock")
	polPath := filepath.Join(dir, "proxy-policy.json")
	if err := os.WriteFile(polPath, []byte(`{"version": 1, "default_action": "ask", "allow_loopback": true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	pb, err := proxybridge.NewBridge(proxybridge.Options{
		SockPath:   sockPath,
		PolicyPath: polPath,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer pb.Close()
	if err := pb.StartControlSocket(); err != nil {
		t.Fatalf("StartControlSocket: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeIgnoreTestErr(ln)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go pb.ServeConn(c)
		}
	}()

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer closeIgnoreTestErr(inR)
	defer closeIgnoreTestErr(inW)

	outBuf := newSyncBuffer()
	errBuf := newSyncBuffer()
	broker, err := New(Config{
		RemoteAddr:  "",
		NoProxy:     false,
		NoPolicy:    true,
		SandboxName: "agbox-proxy1",
		DataDir:     dir,
		AskTimeout:  10 * time.Second,
		Stdin:       inR,
		Stdout:      outBuf,
		Stderr:      errBuf,
		ListSandboxes: func() ([]SandboxCandidate, error) {
			return []SandboxCandidate{{
				Name:           "agbox-proxy1",
				ProxySockPath:  sockPath,
				HasProxyBridge: true,
				IsRunning:      true,
			}}, nil
		},
	})
	if err != nil {
		t.Fatalf("New proxy-only broker: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() {
		runDone <- broker.Run(ctx)
	}()

	pos := outBuf.waitFor(t, 0, "Attached proxy for agbox-proxy1", 5*time.Second)

	proxyURL, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   10 * time.Second,
	}

	// 1. Approve one request.
	type httpRes struct {
		status int
		body   string
		err    error
	}
	res1Ch := make(chan httpRes, 1)
	go func() {
		resp, err := client.Get(upSrv.URL + "/one")
		if err != nil {
			res1Ch <- httpRes{err: err}
			return
		}
		defer closeIgnoreTestErr(resp.Body)
		raw, rErr := io.ReadAll(resp.Body)
		res1Ch <- httpRes{status: resp.StatusCode, body: string(raw), err: rErr}
	}()

	pos = outBuf.waitFor(t, pos, "[PROXY HTTP", 5*time.Second)
	if _, err := io.WriteString(inW, "a\n"); err != nil {
		t.Fatal(err)
	}
	res1 := <-res1Ch
	if res1.err != nil || res1.status != http.StatusOK || res1.body != "ok:/one" {
		t.Fatalf("approve request got %+v, want 200 ok:/one", res1)
	}

	// 2. Deny one request.
	res2Ch := make(chan httpRes, 1)
	go func() {
		resp, err := client.Get(upSrv.URL + "/two")
		if err != nil {
			res2Ch <- httpRes{err: err}
			return
		}
		defer closeIgnoreTestErr(resp.Body)
		raw, rErr := io.ReadAll(resp.Body)
		res2Ch <- httpRes{status: resp.StatusCode, body: string(raw), err: rErr}
	}()

	pos = outBuf.waitFor(t, pos, "[PROXY HTTP", 5*time.Second)
	if _, err := io.WriteString(inW, "d\n"); err != nil {
		t.Fatal(err)
	}
	res2 := <-res2Ch
	if res2.err != nil || res2.status != http.StatusForbidden {
		t.Fatalf("deny request got %+v, want 403", res2)
	}

	// 3. Burst requests drained by one session-domain approval ([sd] + y).
	burstCh := make(chan httpRes, 3)
	for i := 1; i <= 3; i++ {
		path := fmt.Sprintf("/burst%d", i)
		go func(p string) {
			resp, err := client.Get(upSrv.URL + p)
			if err != nil {
				burstCh <- httpRes{err: err}
				return
			}
			defer closeIgnoreTestErr(resp.Body)
			raw, rErr := io.ReadAll(resp.Body)
			burstCh <- httpRes{status: resp.StatusCode, body: string(raw), err: rErr}
		}(path)
	}

	outBuf.waitFor(t, pos, "[PROXY HTTP", 5*time.Second)
	if _, err := io.WriteString(inW, "sd\ny\n"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		r := <-burstCh
		if r.err != nil || r.status != http.StatusOK || !strings.HasPrefix(r.body, "ok:/burst") {
			t.Fatalf("burst request %d got %+v, want 200 ok:/burst*", i, r)
		}
	}

	// 4. Verify detachProxyBridge clears session rules and drops queued items for the detached sandbox.
	broker.queueMu.Lock()
	if len(broker.proxySessions) == 0 {
		broker.queueMu.Unlock()
		t.Fatal("expected active proxy session rules before detach")
	}
	broker.proxyQueue = append(broker.proxyQueue,
		&proxyQueueItem{kind: proxyKindAsk, sandbox: "agbox-proxy1", ask: &remoteproto.ProxyAskPayload{ReqID: "stale-1"}},
		&proxyQueueItem{kind: proxyKindAsk, sandbox: "agbox-other", ask: &remoteproto.ProxyAskPayload{ReqID: "keep-1"}},
	)
	broker.queueMu.Unlock()

	broker.detachProxyBridge()

	broker.queueMu.Lock()
	sessCount := len(broker.proxySessions)
	var remainingIDs []string
	for _, it := range broker.proxyQueue {
		if it.ask != nil {
			remainingIDs = append(remainingIDs, it.ask.ReqID)
		}
	}
	broker.queueMu.Unlock()

	if sessCount != 0 {
		t.Fatalf("expected proxySessions cleared on detach, got %d", sessCount)
	}
	if len(remainingIDs) != 1 || remainingIDs[0] != "keep-1" {
		t.Fatalf("expected only other sandbox items kept on detach, got %v", remainingIDs)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("proxy-only Run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for proxy-only broker shutdown")
	}
}

func startStreamTestEnv(t *testing.T, outputReview bool, useTCPProxy bool, policyJSON string) (
	*Broker, *fakeStreamBridgeSock, *tcpDropProxy, *os.File, *syncBuffer, context.CancelFunc, <-chan error,
) {
	t.Helper()
	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	polPath := ""
	noPolicy := policyJSON == ""
	if !noPolicy {
		polPath = filepath.Join(tmpDir, "policy.json")
		if err := os.WriteFile(polPath, []byte(policyJSON), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bridgeDir := filepath.Join(tmpDir, "sb1")
	if err := os.Mkdir(bridgeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bridge := newFakeStreamBridgeSock(t, bridgeDir)

	ctx, cancel := context.WithCancel(context.Background())
	daemon, err := remotedaemon.New(remotedaemon.Config{
		ListenAddr: "127.0.0.1:0",
		AllowFrom:  []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AllowCWD:   []string{tmpDir},
		Stdout:     newSyncBuffer(),
		Stderr:     newSyncBuffer(),
		PromptConfirm: func(_ context.Context, _ string, _ string) (bool, error) {
			return true, nil
		},
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	addr, err := daemon.Listen()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	go func() {
		// Daemon Serve exits cleanly when ctx is canceled in test cleanup.
		_ = daemon.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		daemon.Close()
	})

	remoteAddr := addr.String()
	var proxy *tcpDropProxy
	if useTCPProxy {
		proxy = newTCPDropProxy(t, remoteAddr)
		remoteAddr = proxy.Addr()
	}

	inR, inW, err := os.Pipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closeIgnoreTestErr(inR)
		closeIgnoreTestErr(inW)
	})

	outBuf := newSyncBuffer()
	errBuf := newSyncBuffer()
	broker, err := New(Config{
		RemoteAddr:   remoteAddr,
		SandboxName:  "agbox-sb1",
		DataDir:      tmpDir,
		PolicyPath:   polPath,
		NoPolicy:     noPolicy,
		NoProxy:      true,
		OutputReview: outputReview,
		AskTimeout:   10 * time.Second,
		Stdin:        inR,
		Stdout:       outBuf,
		Stderr:       errBuf,
		ListSandboxes: func() ([]SandboxCandidate, error) {
			return []SandboxCandidate{{
				Name:      "agbox-sb1",
				SockPath:  bridge.sockPath,
				HasBridge: true,
				IsRunning: true,
			}}, nil
		},
		PromptConfirmPairing: func(_ context.Context, _ string, _ remoteproto.HelloPayload, _ string) (bool, error) {
			return true, nil
		},
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- broker.Run(ctx)
	}()

	select {
	case <-bridge.attachedCh:
	case err := <-runDone:
		t.Fatalf("broker exited before attaching: %v\nstdout:\n%s\nstderr:\n%s", err, outBuf.String(), errBuf.String())
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for bridge attach\nstdout:\n%s\nstderr:\n%s", outBuf.String(), errBuf.String())
	}

	return broker, bridge, proxy, inW, outBuf, cancel, runDone
}

func TestStreamingCommandApprovalAndOutputReviewMutualExclusion(t *testing.T) {
	t.Parallel()

	t.Run("approve_live_stream", func(t *testing.T) {
		t.Parallel()
		_, bridge, _, inW, outBuf, cancel, runDone := startStreamTestEnv(t, false, false, "")
		defer cancel()

		bridge.SendRequest(t, "slot-1", remoteproto.GuestRequest{
			Executable: "/bin/echo",
			Args:       []string{"hello-live-stream"},
			Stream:     true,
		})

		outBuf.waitFor(t, 0, "[l]ive-stream", 5*time.Second)
		if _, err := io.WriteString(inW, "l\n"); err != nil {
			t.Fatal(err)
		}

		select {
		case msg := <-bridge.streamStartCh:
			if msg.SlotID != "slot-1" || !msg.Stream {
				t.Fatalf("unexpected stream_start: %+v", msg)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for stream_start\nstdout:\n%s", outBuf.String())
		}

		var gotOut strings.Builder
		var exitMsg remoteproto.BridgeMessage
		deadline := time.After(5 * time.Second)
		for {
			select {
			case chunkMsg := <-bridge.streamOutCh:
				if chunkMsg.Chunk != nil {
					raw, err := base64.StdEncoding.DecodeString(chunkMsg.Chunk.DataB64)
					if err != nil {
						t.Fatalf("decode stream chunk: %v", err)
					}
					gotOut.Write(raw)
				}
			case exitMsg = <-bridge.streamExitCh:
				goto done
			case <-deadline:
				t.Fatalf("timed out waiting for stream_exit (got stdout %q)", gotOut.String())
			}
		}
	done:
		// Drain any buffered stdout chunks emitted before stream_exit.
		for {
			select {
			case chunkMsg := <-bridge.streamOutCh:
				if chunkMsg.Chunk != nil {
					raw, err := base64.StdEncoding.DecodeString(chunkMsg.Chunk.DataB64)
					if err != nil {
						t.Fatalf("decode stream chunk: %v", err)
					}
					gotOut.Write(raw)
				}
			default:
				goto checked
			}
		}
	checked:
		if exitMsg.Exit == nil || exitMsg.Exit.Status != remoteproto.StatusCompleted || exitMsg.Exit.ExitCode != 0 {
			t.Fatalf("unexpected stream_exit: %+v", exitMsg.Exit)
		}
		if !strings.Contains(gotOut.String(), "hello-live-stream") {
			t.Fatalf("expected streamed stdout to contain hello-live-stream, got %q", gotOut.String())
		}

		cancel()
		if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("broker Run: %v", err)
		}
	})

	t.Run("output_review_mutual_exclusion", func(t *testing.T) {
		t.Parallel()
		_, bridge, _, _, _, cancel, runDone := startStreamTestEnv(t, true, false, "")
		defer cancel()

		bridge.SendRequest(t, "slot-excl", remoteproto.GuestRequest{
			Executable: "/bin/echo",
			Args:       []string{"blocked"},
			Stream:     true,
		})

		select {
		case msg := <-bridge.respCh:
			if msg.Response == nil || msg.Response.Status != remoteproto.StatusDenied || msg.Response.ExitCode != remoteproto.DenyExitCode {
				t.Fatalf("expected denied response, got %+v", msg.Response)
			}
			if !strings.Contains(msg.Response.OperatorNote, "output review") {
				t.Fatalf("expected output review denial note, got %q", msg.Response.OperatorNote)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for mutual-exclusion denial")
		}

		cancel()
		if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("broker Run: %v", err)
		}
	})
}

func TestStreamingCommandCanceledOnRemoteDisconnect(t *testing.T) {
	t.Parallel()

	_, bridge, proxy, inW, outBuf, cancel, runDone := startStreamTestEnv(t, false, true, "")
	defer cancel()

	bridge.SendRequest(t, "slot-drop", remoteproto.GuestRequest{
		Executable: "/bin/sleep",
		Args:       []string{"30"},
		Stream:     true,
	})

	outBuf.waitFor(t, 0, "[l]ive-stream", 5*time.Second)
	if _, err := io.WriteString(inW, "l\n"); err != nil {
		t.Fatal(err)
	}

	select {
	case <-bridge.streamStartCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stream_start")
	}

	// Drop the remote TCP connection abruptly and confirm the active stream cancels.
	proxy.DropActive()

	select {
	case exitMsg := <-bridge.streamExitCh:
		if exitMsg.Exit == nil || exitMsg.Exit.Status != remoteproto.StatusDenied || exitMsg.Exit.ExitCode != remoteproto.DenyExitCode {
			t.Fatalf("expected denied stream_exit on remote drop, got %+v", exitMsg.Exit)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stream_exit after remote TCP drop")
	}

	cancel()
	if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("broker Run: %v", err)
	}
}
