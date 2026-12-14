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
	"agbox/internal/proxypolicy"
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

func (fb *fakeStreamBridgeSock) SendStreamStdin(t *testing.T, slotID string, chunk remoteproto.StreamChunkPayload) {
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
		Op:     "stream_stdin",
		SlotID: slotID,
		Chunk:  &chunk,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatalf("send stream_stdin: %v", err)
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
	return startStreamTestEnvWithRedact(t, outputReview, useTCPProxy, policyJSON, nil)
}

func startStreamTestEnvWithRedact(t *testing.T, outputReview bool, useTCPProxy bool, policyJSON string, extraRedact []string) (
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
		RemoteAddr:          remoteAddr,
		SandboxName:         "agbox-sb1",
		DataDir:             tmpDir,
		PolicyPath:          polPath,
		NoPolicy:            noPolicy,
		NoProxy:             true,
		OutputReview:        outputReview,
		ExtraRedactPatterns: extraRedact,
		AskTimeout:          10 * time.Second,
		Stdin:               inR,
		Stdout:              outBuf,
		Stderr:              errBuf,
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

func newTestProxyUnixPair(t *testing.T) (clientConn *net.UnixConn, serverConn *net.UnixConn) {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "proxy-test.sock")
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeIgnoreTestErr(ln) })

	srvCh := make(chan *net.UnixConn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aErr := ln.AcceptUnix()
		if aErr != nil {
			errCh <- aErr
			return
		}
		srvCh <- c
	}()

	cli, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeIgnoreTestErr(cli) })

	select {
	case srv := <-srvCh:
		t.Cleanup(func() { closeIgnoreTestErr(srv) })
		return cli, srv
	case aErr := <-errCh:
		t.Fatalf("accept unix pair: %v", aErr)
		return nil, nil
	case <-time.After(5 * time.Second):
		t.Fatal("timed out creating unix socket pair")
		return nil, nil
	}
}

func readProxyFrame(t *testing.T, conn *net.UnixConn) remoteproto.ProxyBridgeMessage {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	typ, payload, _, err := remoteproto.ReadFrame(conn, 16*1024*1024)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if typ != "proxy" {
		t.Fatalf("unexpected frame type %q, want proxy", typ)
	}
	var msg remoteproto.ProxyBridgeMessage
	if err := remoteproto.DecodeStrict(payload, &msg); err != nil {
		t.Fatalf("DecodeStrict: %v", err)
	}
	return msg
}

func newUnitProxyBroker(t *testing.T, stdin io.Reader, cfgMut func(*Config)) (*Broker, *net.UnixConn, *syncBuffer, *syncBuffer) {
	t.Helper()
	cli, srv := newTestProxyUnixPair(t)
	outBuf := newSyncBuffer()
	errBuf := newSyncBuffer()
	dataDir := t.TempDir()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		DataDir:    dataDir,
		NoPolicy:   false,
		AskTimeout: 5 * time.Second,
		Stdin:      stdin,
		Stdout:     outBuf,
		Stderr:     errBuf,
	}
	if cfgMut != nil {
		cfgMut(&cfg)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatalf("New broker: %v", err)
	}
	if err := b.initWakePipe(); err != nil {
		t.Fatalf("initWakePipe: %v", err)
	}
	t.Cleanup(b.closeWakePipe)
	b.sbMu.Lock()
	b.proxyConn = cli
	b.activeProxySB = "agbox-unit"
	b.sbMu.Unlock()
	return b, srv, outBuf, errBuf
}

func TestProcessProxyRespReviewAndFormatDetail(t *testing.T) {
	t.Parallel()

	t.Run("approve_view_edit_and_format_detail", func(t *testing.T) {
		t.Parallel()
		var viewed string
		editCalls := 0
		b, srv, _, errBuf := newUnitProxyBroker(t, strings.NewReader("v\nr\nr\na\n"), func(cfg *Config) {
			cfg.ViewText = func(_ context.Context, text string) {
				viewed = text
			}
			cfg.EditBytes = func(_ context.Context, prefix string, content []byte) ([]byte, error) {
				editCalls++
				if editCalls == 1 {
					return nil, errors.New("editor failed once")
				}
				if prefix != "proxy-resp" {
					t.Errorf("unexpected edit prefix %q", prefix)
				}
				return []byte("redacted-body"), nil
			}
		})

		rv := &remoteproto.ProxyResponseReviewPayload{
			ReqID:          "resp-1",
			Method:         "GET",
			Scheme:         "https",
			Host:           "api.example.com",
			Port:           443,
			Path:           "/v1/data",
			Status:         "200 OK",
			DurationMS:     42,
			ContentType:    "text/plain",
			RedirectTarget: "https://api.example.com/v2",
			RedactedCount:  2,
			Headers:        map[string][]string{"X-Test": {"val1"}},
			BodyB64:        base64.StdEncoding.EncodeToString([]byte("secret-body")),
		}
		b.processProxyItem(context.Background(), &proxyQueueItem{
			kind:       proxyKindRespReview,
			sandbox:    "agbox-unit",
			respReview: rv,
		})

		msg := readProxyFrame(t, srv)
		if msg.Op != "resp_decision" || msg.ResponseDecision == nil {
			t.Fatalf("unexpected msg: %+v", msg)
		}
		dec := msg.ResponseDecision
		if !dec.Approve || !dec.BodyEdited {
			t.Fatalf("expected approved edited decision, got %+v", dec)
		}
		decoded, err := base64.StdEncoding.DecodeString(dec.EditedBodyB64)
		if err != nil || string(decoded) != "redacted-body" {
			t.Fatalf("expected edited body 'redacted-body', got %q (err=%v)", string(decoded), err)
		}
		if !strings.Contains(viewed, "HTTP 200 OK") || !strings.Contains(viewed, "X-Test: val1") || !strings.Contains(viewed, "secret-body") {
			t.Fatalf("unexpected formatProxyRespDetail output: %q", viewed)
		}
		if !strings.Contains(errBuf.String(), "Editor failed:") {
			t.Fatalf("expected editor error log, got %q", errBuf.String())
		}

		// Also verify formatProxyRespDetail binary branch.
		binDetail := formatProxyRespDetail(rv, []byte{0x00, 0x01, 0x02})
		if !strings.Contains(binDetail, "<binary body>") {
			t.Fatalf("expected <binary body> in detail, got %q", binDetail)
		}
	})

	t.Run("deny_regular_and_sse", func(t *testing.T) {
		t.Parallel()
		b, srv, _, _ := newUnitProxyBroker(t, strings.NewReader("d\na\nd\n"), nil)

		b.processProxyRespReview(context.Background(), &proxyQueueItem{
			kind:    proxyKindRespReview,
			sandbox: "agbox-unit",
			respReview: &remoteproto.ProxyResponseReviewPayload{
				ReqID:   "resp-deny",
				Method:  "GET",
				Scheme:  "http",
				Host:    "example.com",
				Port:    80,
				Path:    "/bin",
				Status:  "200 OK",
				BodyB64: base64.StdEncoding.EncodeToString([]byte{0x00, 0xff}),
			},
		})
		m1 := readProxyFrame(t, srv)
		if m1.ResponseDecision == nil || m1.ResponseDecision.Approve {
			t.Fatalf("expected deny for resp-deny, got %+v", m1.ResponseDecision)
		}

		b.processProxyRespReview(context.Background(), &proxyQueueItem{
			kind:    proxyKindRespReview,
			sandbox: "agbox-unit",
			respReview: &remoteproto.ProxyResponseReviewPayload{
				ReqID:  "resp-sse-allow",
				Method: "GET",
				Scheme: "https",
				Host:   "sse.example.com",
				Port:   443,
				Path:   "/events",
				Status: "200 OK",
				IsSSE:  true,
			},
		})
		m2 := readProxyFrame(t, srv)
		if m2.ResponseDecision == nil || !m2.ResponseDecision.Approve || !m2.ResponseDecision.StreamWithoutBuff {
			t.Fatalf("expected SSE approve with StreamWithoutBuff, got %+v", m2.ResponseDecision)
		}

		b.processProxyRespReview(context.Background(), &proxyQueueItem{
			kind:    proxyKindRespReview,
			sandbox: "agbox-unit",
			respReview: &remoteproto.ProxyResponseReviewPayload{
				ReqID:  "resp-sse-deny",
				Method: "GET",
				Scheme: "https",
				Host:   "sse.example.com",
				Port:   443,
				Path:   "/events",
				Status: "200 OK",
				IsSSE:  true,
			},
		})
		m3 := readProxyFrame(t, srv)
		if m3.ResponseDecision == nil || m3.ResponseDecision.Approve {
			t.Fatalf("expected SSE deny, got %+v", m3.ResponseDecision)
		}
	})

	t.Run("corrupt_body_b64_fails_closed", func(t *testing.T) {
		t.Parallel()
		b, srv, _, errBuf := newUnitProxyBroker(t, strings.NewReader("a\n"), nil)
		b.processProxyRespReview(context.Background(), &proxyQueueItem{
			kind:    proxyKindRespReview,
			sandbox: "agbox-unit",
			respReview: &remoteproto.ProxyResponseReviewPayload{
				ReqID:   "resp-corrupt",
				Method:  "GET",
				Scheme:  "https",
				Host:    "example.com",
				Port:    443,
				Path:    "/bad",
				Status:  "200 OK",
				BodyB64: "!!!not-valid-base64!!!",
			},
		})
		msg := readProxyFrame(t, srv)
		if msg.ResponseDecision == nil || msg.ResponseDecision.Approve || msg.ResponseDecision.ReqID != "resp-corrupt" {
			t.Fatalf("expected fail-closed deny on corrupt BodyB64, got %+v", msg.ResponseDecision)
		}
		if !strings.Contains(errBuf.String(), "failed to decode response body preview") {
			t.Fatalf("expected decode error log, got %q", errBuf.String())
		}
	})

	t.Run("timeout_denies", func(t *testing.T) {
		t.Parallel()
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			closeIgnoreTestErr(inR)
			closeIgnoreTestErr(inW)
		})
		b, srv, _, _ := newUnitProxyBroker(t, inR, func(cfg *Config) {
			cfg.AskTimeout = 80 * time.Millisecond
		})
		b.processProxyRespReview(context.Background(), &proxyQueueItem{
			kind:    proxyKindRespReview,
			sandbox: "agbox-unit",
			respReview: &remoteproto.ProxyResponseReviewPayload{
				ReqID:   "resp-timeout",
				Method:  "GET",
				Scheme:  "https",
				Host:    "example.com",
				Port:    443,
				Path:    "/slow",
				Status:  "200 OK",
				BodyB64: base64.StdEncoding.EncodeToString([]byte("hi")),
			},
		})
		msg := readProxyFrame(t, srv)
		if msg.ResponseDecision == nil || msg.ResponseDecision.Approve {
			t.Fatalf("expected timeout deny, got %+v", msg.ResponseDecision)
		}
	})
}

func TestProcessProxyPrivateIP(t *testing.T) {
	t.Parallel()

	t.Run("allow_session_and_deny", func(t *testing.T) {
		t.Parallel()
		b, srv, _, _ := newUnitProxyBroker(t, strings.NewReader("a\ns\nd\n"), nil)
		cases := []struct {
			reqID      string
			wantAllow  bool
			wantReason string
		}{
			{reqID: "ip-a", wantAllow: true, wantReason: ""},
			{reqID: "ip-s", wantAllow: true, wantReason: "session"},
			{reqID: "ip-d", wantAllow: false, wantReason: ""},
		}
		for _, tc := range cases {
			b.processProxyItem(context.Background(), &proxyQueueItem{
				kind:    proxyKindPrivateIP,
				sandbox: "agbox-unit",
				privIP: &remoteproto.ProxyPrivateIPConfirmPayload{
					ReqID:      tc.reqID,
					Method:     "GET",
					Scheme:     "http",
					Host:       "internal.local",
					Port:       8080,
					Path:       "/health",
					ResolvedIP: "10.0.0.5",
					IPClass:    "private",
				},
			})
			msg := readProxyFrame(t, srv)
			if msg.Op != "private_ip_decision" || msg.Decision == nil {
				t.Fatalf("%s: unexpected msg %+v", tc.reqID, msg)
			}
			if msg.Decision.ReqID != tc.reqID || msg.Decision.Allow != tc.wantAllow || msg.Decision.Reason != tc.wantReason {
				t.Fatalf("%s: got %+v, want allow=%v reason=%q", tc.reqID, msg.Decision, tc.wantAllow, tc.wantReason)
			}
		}
	})

	t.Run("timeout_denies", func(t *testing.T) {
		t.Parallel()
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			closeIgnoreTestErr(inR)
			closeIgnoreTestErr(inW)
		})
		b, srv, _, _ := newUnitProxyBroker(t, inR, func(cfg *Config) {
			cfg.AskTimeout = 80 * time.Millisecond
		})
		b.processProxyPrivateIP(context.Background(), &proxyQueueItem{
			kind:    proxyKindPrivateIP,
			sandbox: "agbox-unit",
			privIP: &remoteproto.ProxyPrivateIPConfirmPayload{
				ReqID:      "ip-timeout",
				Method:     "GET",
				Scheme:     "http",
				Host:       "internal.local",
				Port:       80,
				Path:       "/",
				ResolvedIP: "127.0.0.1",
				IPClass:    "loopback",
			},
		})
		msg := readProxyFrame(t, srv)
		if msg.Op != "private_ip_decision" || msg.Decision == nil || msg.Decision.Allow {
			t.Fatalf("expected timeout deny, got %+v", msg)
		}
	})
}

func TestHandleSaveProxyPolicyRuleAndSanitizeRuleToken(t *testing.T) {
	t.Parallel()

	t.Run("sanitizeRuleToken", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			in   string
			want string
		}{
			{in: "api.github.com", want: "api-github-com"},
			{in: "127.0.0.1:8080", want: "127-0-0-1-8080"},
			{in: "UPPER_CASE!@#", want: "host"},
			{in: "", want: "host"},
			{in: "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.r", want: "a-b-c-d-e-f-g-h-i-j-k-l-m-n-o-p-"},
		}
		for _, tc := range cases {
			if got := sanitizeRuleToken(tc.in); got != tc.want {
				t.Errorf("sanitizeRuleToken(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
	})

	t.Run("scopes_cancel_and_session_drain", func(t *testing.T) {
		t.Parallel()
		// Test cancel (Enter), cancel on confirm ("n"), then scopes 1, 2, 3 via processProxyAsk [sp].
		// Also verify queued asks for the same host drain immediately after saving.
		b, srv, _, _ := newUnitProxyBroker(t, strings.NewReader("\n1\nn\nsp\n1\ny\nsp\n2\ny\nsp\n3\ny\n"), nil)
		askBase := &remoteproto.ProxyAskPayload{
			ReqID:  "sp-1",
			Method: "GET",
			Scheme: "https",
			Host:   "api.example.com",
			Port:   443,
			Path:   "/v1/items",
		}
		if b.handleSaveProxyPolicyRule(context.Background(), askBase) {
			t.Fatal("expected Enter to cancel save")
		}
		if b.handleSaveProxyPolicyRule(context.Background(), askBase) {
			t.Fatal("expected 'n' confirmation to cancel save")
		}

		// Queue a second matching ask for /v1/items/sub before saving scope 1 via processProxyAsk.
		b.enqueueProxyItem(&proxyQueueItem{
			kind:    proxyKindAsk,
			sandbox: "agbox-unit",
			ask: &remoteproto.ProxyAskPayload{
				ReqID:  "sp-queued-1",
				Method: "GET",
				Scheme: "https",
				Host:   "api.example.com",
				Port:   443,
				Path:   "/v1/items/sub",
			},
		})
		b.processProxyAsk(context.Background(), &proxyQueueItem{
			kind:    proxyKindAsk,
			sandbox: "agbox-unit",
			ask:     askBase,
		})

		// Expect session_rule, decision for sp-1, and drained decision for sp-queued-1.
		gotOps := make(map[string]int)
		gotDecisions := make(map[string]bool)
		for i := 0; i < 3; i++ {
			m := readProxyFrame(t, srv)
			gotOps[m.Op]++
			if m.Op == "decision" && m.Decision != nil {
				gotDecisions[m.Decision.ReqID] = m.Decision.Allow
			}
		}
		if gotOps["session_rule"] != 1 || !gotDecisions["sp-1"] || !gotDecisions["sp-queued-1"] {
			t.Fatalf("expected session_rule + both decisions allowed, got ops=%v decisions=%v", gotOps, gotDecisions)
		}

		// Clear local sessions and test scope 2 and scope 3 saving into the created policy file.
		b.clearProxyStateForSandbox("agbox-unit")
		polPath := filepath.Join(b.cfg.DataDir, "proxy-policy.json")
		rel1, _, err := proxypolicy.NewReloader(polPath, false)
		if err != nil {
			t.Fatalf("NewReloader after scope 1: %v", err)
		}
		pol, _, err := rel1.Current()
		if err != nil || len(pol.Rules) != 1 {
			t.Fatalf("expected 1 saved rule in %s, got len=%d err=%v", polPath, len(pol.Rules), err)
		}

		ask2 := &remoteproto.ProxyAskPayload{
			ReqID:         "sp-2",
			Method:        "POST",
			Scheme:        "https",
			Host:          "two.example.com",
			Port:          443,
			Path:          "/submit",
			PolicyPath:    polPath,
			PolicyHashHex: rel1.HashHex(),
		}
		b.processProxyAsk(context.Background(), &proxyQueueItem{kind: proxyKindAsk, sandbox: "agbox-unit", ask: ask2})
		_ = readProxyFrame(t, srv) // session_rule
		mDec2 := readProxyFrame(t, srv)
		if mDec2.Op != "decision" || mDec2.Decision == nil || !mDec2.Decision.Allow {
			t.Fatalf("expected allow decision for sp-2, got %+v", mDec2)
		}

		rel2, _, err := proxypolicy.NewReloader(polPath, false)
		if err != nil {
			t.Fatalf("NewReloader after scope 2: %v", err)
		}
		ask3 := &remoteproto.ProxyAskPayload{
			ReqID:         "sp-3",
			Method:        "DELETE",
			Scheme:        "https",
			Host:          "three.example.com",
			Port:          443,
			Path:          "/all",
			PolicyPath:    polPath,
			PolicyHashHex: rel2.HashHex(),
		}
		b.processProxyAsk(context.Background(), &proxyQueueItem{kind: proxyKindAsk, sandbox: "agbox-unit", ask: ask3})
		_ = readProxyFrame(t, srv) // session_rule
		mDec3 := readProxyFrame(t, srv)
		if mDec3.Op != "decision" || mDec3.Decision == nil || !mDec3.Decision.Allow {
			t.Fatalf("expected allow decision for sp-3, got %+v", mDec3)
		}

		polFinal, _, err := proxypolicy.LoadCheckedFile(polPath, false)
		if err != nil || len(polFinal.Rules) != 3 {
			t.Fatalf("expected 3 saved rules, got %d (err=%v)", len(polFinal.Rules), err)
		}
	})

	t.Run("subprompt_timeout_does_not_hang", func(t *testing.T) {
		t.Parallel()
		for _, choice := range []string{"sd\n", "sp\n"} {
			inR, inW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(inW, choice); err != nil {
				closeIgnoreTestErr(inR)
				closeIgnoreTestErr(inW)
				t.Fatal(err)
			}
			b, srv, _, _ := newUnitProxyBroker(t, inR, func(cfg *Config) {
				cfg.AskTimeout = 120 * time.Millisecond
			})
			start := time.Now()
			b.processProxyAsk(context.Background(), &proxyQueueItem{
				kind:    proxyKindAsk,
				sandbox: "agbox-unit",
				ask: &remoteproto.ProxyAskPayload{
					ReqID:  "sub-timeout",
					Method: "GET",
					Scheme: "https",
					Host:   "slow.example.com",
					Port:   443,
					Path:   "/",
				},
			})
			elapsed := time.Since(start)
			closeIgnoreTestErr(inR)
			closeIgnoreTestErr(inW)
			if elapsed > 2*time.Second {
				t.Fatalf("sub-prompt %q took too long: %v", strings.TrimSpace(choice), elapsed)
			}
			msg := readProxyFrame(t, srv)
			if msg.Op != "decision" || msg.Decision == nil || msg.Decision.Allow {
				t.Fatalf("expected timeout deny for %q, got %+v", strings.TrimSpace(choice), msg)
			}
		}
	})
}

func TestFormatProxyAskDetailAndViewAction(t *testing.T) {
	t.Parallel()

	textAsk := &remoteproto.ProxyAskPayload{
		ReqID:    "ask-detail-1",
		Method:   "POST",
		Scheme:   "https",
		Host:     "api.example.com",
		Port:     443,
		Path:     "/v1/upload",
		RawQuery: "x=1",
		Headers: map[string][]string{
			"Authorization": {"Bearer super-secret"},
			"Cookie":        {"sid=secret-cookie"},
			"Content-Type":  {"application/json"},
		},
		BodySize:       16,
		BodyPreviewB64: base64.StdEncoding.EncodeToString([]byte(`{"hello":"world"}`)),
	}
	detail := formatProxyAskDetail(textAsk)
	if strings.Contains(detail, "super-secret") || strings.Contains(detail, "secret-cookie") {
		t.Fatalf("sensitive headers leaked in detail: %q", detail)
	}
	if !strings.Contains(detail, "Authorization: [MASKED]") || !strings.Contains(detail, "Cookie: [MASKED]") {
		t.Fatalf("expected masked Authorization and Cookie, got %q", detail)
	}
	if !strings.Contains(detail, "Content-Type: application/json") || !strings.Contains(detail, `{"hello":"world"}`) {
		t.Fatalf("expected header and text body preview, got %q", detail)
	}

	binAsk := &remoteproto.ProxyAskPayload{
		Method:         "POST",
		Scheme:         "http",
		Host:           "example.com",
		Port:           80,
		Path:           "/bin",
		BodySize:       3,
		BodyPreviewB64: base64.StdEncoding.EncodeToString([]byte{0x00, 0x01, 0x02}),
	}
	if got := formatProxyAskDetail(binAsk); !strings.Contains(got, "<binary body>") {
		t.Fatalf("expected <binary body>, got %q", got)
	}

	badB64Ask := &remoteproto.ProxyAskPayload{
		Method:         "POST",
		Scheme:         "http",
		Host:           "example.com",
		Port:           80,
		Path:           "/bad",
		BodySize:       3,
		BodyPreviewB64: "!!!invalid!!!",
	}
	if got := formatProxyAskDetail(badB64Ask); !strings.Contains(got, "<invalid base64 body preview>") {
		t.Fatalf("expected <invalid base64 body preview>, got %q", got)
	}

	// Verify [v] action in processProxyAsk calls ViewText with formatProxyAskDetail output.
	var viewed string
	b, srv, _, _ := newUnitProxyBroker(t, strings.NewReader("v\na\n"), func(cfg *Config) {
		cfg.ViewText = func(_ context.Context, text string) {
			viewed = text
		}
	})
	b.processProxyAsk(context.Background(), &proxyQueueItem{
		kind:    proxyKindAsk,
		sandbox: "agbox-unit",
		ask:     textAsk,
	})
	msg := readProxyFrame(t, srv)
	if msg.Op != "decision" || msg.Decision == nil || !msg.Decision.Allow {
		t.Fatalf("expected allow after [v] + [a], got %+v", msg)
	}
	if !strings.Contains(viewed, "Authorization: [MASKED]") {
		t.Fatalf("expected viewed detail to contain masked Authorization, got %q", viewed)
	}
}

func TestStreamStdinCancelPromptAndCLIRedaction(t *testing.T) {
	t.Parallel()

	t.Run("stream_stdin_and_cli_redact_when_auto_redact_disabled", func(t *testing.T) {
		t.Parallel()
		polJSON := `{"version":1,"default_action":"ask","auto_redact":{"enabled":false},"rules":[]}`
		_, bridge, _, inW, outBuf, cancel, runDone := startStreamTestEnvWithRedact(
			t, false, false, polJSON, []string{`CUSTOM_SECRET_[0-9]+`},
		)
		defer cancel()

		bridge.SendRequest(t, "slot-stdin", remoteproto.GuestRequest{
			Executable: "/bin/cat",
			Stream:     true,
		})

		outBuf.waitFor(t, 0, "[l]ive-stream", 5*time.Second)
		if _, err := io.WriteString(inW, "l\n"); err != nil {
			t.Fatal(err)
		}

		select {
		case msg := <-bridge.streamStartCh:
			if msg.SlotID != "slot-stdin" {
				t.Fatalf("unexpected stream_start: %+v", msg)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for stream_start")
		}

		// Send stdin chunk containing a secret matching --redact-pattern, then EOF.
		bridge.SendStreamStdin(t, "slot-stdin", remoteproto.StreamChunkPayload{
			Seq:     1,
			DataB64: base64.StdEncoding.EncodeToString([]byte("token=CUSTOM_SECRET_4242\n")),
		})
		bridge.SendStreamStdin(t, "slot-stdin", remoteproto.StreamChunkPayload{
			Seq: 2,
			EOF: true,
		})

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
				goto drain
			case <-deadline:
				t.Fatalf("timed out waiting for stream_exit (got stdout %q)", gotOut.String())
			}
		}
	drain:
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
				goto verify
			}
		}
	verify:
		if exitMsg.Exit == nil || exitMsg.Exit.Status != remoteproto.StatusCompleted || exitMsg.Exit.ExitCode != 0 {
			t.Fatalf("unexpected stream_exit: %+v", exitMsg.Exit)
		}
		if strings.Contains(gotOut.String(), "CUSTOM_SECRET_4242") {
			t.Fatalf("CLI --redact-pattern secret leaked in stream stdout: %q", gotOut.String())
		}
		if !strings.Contains(gotOut.String(), "[REDACTED:CUSTOM]") {
			t.Fatalf("expected [REDACTED:CUSTOM] in stream stdout, got %q", gotOut.String())
		}
		if exitMsg.Exit.RedactedCount < 1 {
			t.Fatalf("expected RedactedCount >= 1, got %d", exitMsg.Exit.RedactedCount)
		}

		cancel()
		if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("broker Run: %v", err)
		}
	})

	t.Run("handleCancelStreamPrompt_idle_and_active", func(t *testing.T) {
		t.Parallel()
		broker, bridge, _, inW, outBuf, cancel, runDone := startStreamTestEnv(t, false, false, "")
		defer cancel()

		// Pressing [k] when no stream is active prints the idle message.
		if _, err := io.WriteString(inW, "k\n"); err != nil {
			t.Fatal(err)
		}
		pos := outBuf.waitFor(t, 0, "No active streaming commands.", 5*time.Second)

		// Start a long-running streaming command.
		bridge.SendRequest(t, "slot-cancel-k", remoteproto.GuestRequest{
			Executable: "/bin/sleep",
			Args:       []string{"30"},
			Stream:     true,
		})
		pos = outBuf.waitFor(t, pos, "[l]ive-stream", 5*time.Second)
		if _, err := io.WriteString(inW, "l\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-bridge.streamStartCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for stream_start")
		}

		// Press [k] and confirm [y] to cancel the active streaming command.
		if _, err := io.WriteString(inW, "k\ny\n"); err != nil {
			t.Fatal(err)
		}
		outBuf.waitFor(t, pos, "Sent CANCEL for streaming command", 5*time.Second)

		select {
		case exitMsg := <-bridge.streamExitCh:
			if exitMsg.Exit == nil || exitMsg.Exit.Status != remoteproto.StatusDenied {
				t.Fatalf("expected denied stream_exit on cancel, got %+v", exitMsg.Exit)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for stream_exit after [k] cancel")
		}

		// Ensure broker is still alive after cancel.
		if !broker.remoteSupportsStream() {
			t.Fatal("expected broker remote stream capability still active")
		}
		cancel()
		if err := <-runDone; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("broker Run: %v", err)
		}
	})
}

func TestHandleConnectRemotePromptAndTriggerReattach(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bridgeDir := filepath.Join(tmpDir, "sb-dyn")
	if err := os.Mkdir(bridgeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bridge := newFakeStreamBridgeSock(t, bridgeDir)

	proxySock := filepath.Join(tmpDir, "proxy.sock")
	pb, err := proxybridge.NewBridge(proxybridge.Options{SockPath: proxySock})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer pb.Close()
	if err := pb.StartControlSocket(); err != nil {
		t.Fatalf("StartControlSocket: %v", err)
	}

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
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
		daemonCancel()
		t.Fatal(err)
	}
	dAddr, err := daemon.Listen()
	if err != nil {
		daemonCancel()
		t.Fatal(err)
	}
	go func() {
		// Daemon Serve exits cleanly when daemonCtx is canceled in test cleanup.
		_ = daemon.Serve(daemonCtx)
	}()
	t.Cleanup(func() {
		daemonCancel()
		daemon.Close()
	})

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closeIgnoreTestErr(inR)
		closeIgnoreTestErr(inW)
	})

	outBuf := newSyncBuffer()
	errBuf := newSyncBuffer()
	broker, err := New(Config{
		RemoteAddr:  "",
		NoProxy:     false,
		NoPolicy:    true,
		SandboxName: "agbox-dyn",
		DataDir:     tmpDir,
		AskTimeout:  5 * time.Second,
		Stdin:       inR,
		Stdout:      outBuf,
		Stderr:      errBuf,
		ListSandboxes: func() ([]SandboxCandidate, error) {
			return []SandboxCandidate{{
				Name:           "agbox-dyn",
				SockPath:       bridge.sockPath,
				ProxySockPath:  proxySock,
				HasBridge:      true,
				HasProxyBridge: true,
				IsRunning:      true,
			}}, nil
		},
		PromptConfirmPairing: func(_ context.Context, _ string, _ remoteproto.HelloPayload, _ string) (bool, error) {
			return true, nil
		},
	})
	if err != nil {
		t.Fatalf("New broker: %v", err)
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	runDone := make(chan error, 1)
	go func() {
		runDone <- broker.Run(runCtx)
	}()

	// Starts in proxy-only mode.
	pos := outBuf.waitFor(t, 0, "Attached proxy for agbox-dyn", 5*time.Second)

	// 1. Invalid address and empty cancel on [n].
	if _, err := io.WriteString(inW, "n\n\nn\nbad-addr\n"); err != nil {
		t.Fatal(err)
	}
	errBuf.waitFor(t, 0, "Invalid remote address", 5*time.Second)

	// 2. Connect to live remote daemon from proxy-only mode via [n].
	if _, err := io.WriteString(inW, "n\n"+dAddr.String()+"\n"); err != nil {
		t.Fatal(err)
	}
	pos = outBuf.waitFor(t, pos, "Connected to remote", 5*time.Second)

	// triggerSandboxReattach should cause sandboxAttachLoop to attach remote.sock.
	select {
	case <-bridge.attachedCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for remote bridge attach after [n] connect\nstdout:\n%s", outBuf.String())
	}

	// 3. Disconnect remote daemon via [n] + y. Broker must stay alive in proxy mode
	// without leaking remoteSupervisorLoop or killing the run context.
	if _, err := io.WriteString(inW, "n\ny\n"); err != nil {
		t.Fatal(err)
	}
	pos = outBuf.waitFor(t, pos, "Disconnected from remote daemon.", 5*time.Second)

	// Confirm proxy bridge reattaches cleanly and broker stays running.
	outBuf.waitFor(t, pos, "Attached proxy for agbox-dyn", 5*time.Second)

	broker.remoteMu.Lock()
	paired := broker.paired
	addr := broker.remoteAddr
	noRemote := broker.noRemote
	rCancel := broker.remoteCancel
	broker.remoteMu.Unlock()
	if paired || addr != "" || !noRemote || rCancel != nil {
		t.Fatalf("unexpected remote state after disconnect: paired=%v addr=%q noRemote=%v cancelNil=%v", paired, addr, noRemote, rCancel == nil)
	}

	select {
	case err := <-runDone:
		t.Fatalf("broker exited unexpectedly after remote disconnect: %v", err)
	default:
	}

	cancelRun()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("broker Run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for broker shutdown")
	}
}
