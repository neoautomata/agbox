package proxybridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"agbox/internal/remoteproto"

	"github.com/hanwen/go-fuse/v2/fuse"
)

func TestMuxSessionBidirectionalAndKeepalive(t *testing.T) {
	hostMux := NewMuxSession(8)
	guestMux := NewMuxSession(8)
	defer hostMux.Close()
	defer guestMux.Close()

	// Pump frames between hostMux and guestMux.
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

	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		st, err := hostMux.AcceptStream()
		if err != nil {
			return
		}
		defer func() {
			// Ignore close error on test echo stream teardown.
			_ = st.Close()
		}()
		// Ignore copy error because peer EOF terminates the echo loop.
		_, _ = io.Copy(st, st)
	}()

	cli, err := guestMux.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	payload := strings.Repeat("hello-mux-stream-", 1000)
	writeErrCh := make(chan error, 1)
	go func() {
		if _, err := io.WriteString(cli, payload); err != nil {
			writeErrCh <- err
			return
		}
		writeErrCh <- cli.CloseWrite()
	}()
	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := <-writeErrCh; err != nil {
		t.Fatalf("write/CloseWrite: %v", err)
	}
	if err := cli.Close(); err != nil {
		t.Fatalf("cli.Close: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("mux echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	<-echoDone
}

func TestProxyPreDNSDenyAndMITMPathEnforcement(t *testing.T) {
	// Start an upstream HTTPS server on loopback.
	upSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.WriteString(w, "upstream:"+r.URL.Path); err != nil {
			t.Errorf("write upstream response: %v", err)
		}
	}))
	defer upSrv.Close()

	upURL, err := url.Parse(upSrv.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	upPort := upURL.Port()

	upCAs := x509.NewCertPool()
	upCAs.AddCert(upSrv.Certificate())

	dir := t.TempDir()
	polPath := filepath.Join(dir, "proxy-policy.json")
	polJSON := `{
  "version": 1,
  "default_action": "deny",
  "allow_loopback": true,
  "rules": [
    {
      "id": "deny-exfil",
      "action": "deny",
      "hosts": ["*.exfil.example"],
      "paths": {"allow_any_path": true}
    },
    {
      "id": "allow-test-path",
      "action": "allow",
      "schemes": ["https"],
      "hosts": ["127.0.0.1"],
      "ports": [` + upPort + `],
      "methods": ["GET"],
      "paths": {"prefix": ["/allowed"]}
    }
  ]
}`
	if err := os.WriteFile(polPath, []byte(polJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	var dnsCalls atomic.Int32
	b, err := NewBridge(Options{
		SockPath:        filepath.Join(dir, "proxy.sock"),
		PolicyPath:      polPath,
		UpstreamRootCAs: upCAs,
		LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			dnsCalls.Add(1)
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	// Start a local TCP listener forwarding directly into b.ServeConn.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
			go b.ServeConn(c)
		}
	}()

	// 1. Denied domain must fail CONNECT with 403 and ZERO DNS calls.
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, "CONNECT secret.exfil.example:443 HTTP/1.1\r\nHost: secret.exfil.example:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if cErr := c.Close(); cErr != nil {
		t.Fatalf("close CONNECT conn: %v", cErr)
	}
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for denied domain, got %d", resp.StatusCode)
	}
	if dnsCalls.Load() != 0 {
		t.Fatalf("expected 0 DNS lookups for denied domain, got %d", dnsCalls.Load())
	}

	// 2. Configure an HTTP client trusting the sandbox's ephemeral CA.
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(b.EphemeralCA().CertPEM()) {
		t.Fatal("failed to parse ephemeral CA PEM")
	}
	proxyURL, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	cli := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
			},
		},
	}

	// Allowed path succeeds through MITM.
	r1, err := cli.Get(upSrv.URL + "/allowed/items")
	if err != nil {
		t.Fatalf("GET /allowed/items failed: %v", err)
	}
	body1, err := io.ReadAll(r1.Body)
	if err != nil {
		t.Fatalf("read /allowed/items body: %v", err)
	}
	if err := r1.Body.Close(); err != nil {
		t.Fatalf("close /allowed/items body: %v", err)
	}
	if r1.StatusCode != http.StatusOK || string(body1) != "upstream:/allowed/items" {
		t.Fatalf("unexpected response for /allowed/items: status=%d body=%q", r1.StatusCode, string(body1))
	}

	// Disallowed path is denied with 403.
	r2, err := cli.Get(upSrv.URL + "/secret/key")
	if err != nil {
		t.Fatalf("GET /secret/key failed: %v", err)
	}
	if err := r2.Body.Close(); err != nil {
		t.Fatalf("close /secret/key body: %v", err)
	}
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for /secret/key, got %d", r2.StatusCode)
	}
}

func TestProxyBrokerPhase1AndPhase2ResponseReview(t *testing.T) {
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.WriteString(w, "token=AKIAIOSFODNN7EXAMPLE ok"); err != nil {
			t.Errorf("write upstream response: %v", err)
		}
	}))
	defer upSrv.Close()

	dir := t.TempDir()
	sockPath := filepath.Join(dir, "proxy.sock")
	polPath := filepath.Join(dir, "proxy-policy.json")
	if err := os.WriteFile(polPath, []byte(`{"version": 1, "default_action": "ask", "allow_loopback": true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := NewBridge(Options{
		SockPath:   sockPath,
		PolicyPath: polPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.StartControlSocket(); err != nil {
		t.Fatal(err)
	}

	// Attach a mock broker over proxy.sock that approves Phase 1 with ReviewResponse=true
	// and edits the redacted response in Phase 2.
	ctrlConn, err := DialControl(sockPath)
	if err != nil {
		t.Fatalf("DialControl: %v", err)
	}
	defer func() {
		// Ignore close error on test control connection teardown.
		_ = ctrlConn.Close()
	}()
	if _, err := remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{Op: "attach"}, proxyControlMaxFrame); err != nil {
		t.Fatal(err)
	}
	typ, payload, _, err := remoteproto.ReadFrame(ctrlConn, proxyControlMaxFrame)
	if err != nil || typ != "proxy" {
		t.Fatalf("attach reply failed: typ=%q err=%v", typ, err)
	}
	var attachMsg remoteproto.ProxyBridgeMessage
	if err := remoteproto.DecodeStrict(payload, &attachMsg); err != nil || attachMsg.Op != "attach_ok" {
		t.Fatalf("unexpected attach reply: %+v err=%v", attachMsg, err)
	}

	go func() {
		for {
			_, raw, _, err := remoteproto.ReadFrame(ctrlConn, proxyControlMaxFrame)
			if err != nil {
				return
			}
			var m remoteproto.ProxyBridgeMessage
			if err := remoteproto.DecodeStrict(raw, &m); err != nil {
				return
			}
			switch m.Op {
			case "ask":
				if _, wErr := remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{
					Op: "decision",
					Decision: &remoteproto.ProxyDecisionPayload{
						ReqID:          m.Ask.ReqID,
						Allow:          true,
						ReviewResponse: true,
					},
				}, proxyControlMaxFrame); wErr != nil {
					return
				}
			case "resp_review":
				gotBody, dErr := base64.StdEncoding.DecodeString(m.ResponseReview.BodyB64)
				if dErr != nil {
					t.Errorf("decode BodyB64: %v", dErr)
					return
				}
				if strings.Contains(string(gotBody), "AKIAIOSFODNN7EXAMPLE") {
					t.Errorf("expected auto-redaction before Phase 2 review, got %q", string(gotBody))
				}
				edited := base64.StdEncoding.EncodeToString([]byte("reviewed-and-approved"))
				if _, wErr := remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{
					Op: "resp_decision",
					ResponseDecision: &remoteproto.ProxyResponseDecisionPayload{
						ReqID:         m.ResponseReview.ReqID,
						Approve:       true,
						BodyEdited:    true,
						EditedBodyB64: edited,
					},
				}, proxyControlMaxFrame); wErr != nil {
					return
				}
			}
		}
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
			go b.ServeConn(c)
		}
	}()

	proxyURL, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := cli.Get(upSrv.URL + "/data")
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read reviewed response: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close reviewed response: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "reviewed-and-approved" {
		t.Fatalf("unexpected reviewed response: status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestMuxSessionWindowOverflowNoDeadlock(t *testing.T) {
	sess := NewMuxSession(4)
	defer sess.Close()

	openFrame, err := EncodeMuxFrame(1, MuxFrameOpen, nil)
	if err != nil {
		t.Fatalf("EncodeMuxFrame OPEN: %v", err)
	}
	if err := sess.FeedTx(openFrame); err != nil {
		t.Fatalf("FeedTx OPEN: %v", err)
	}
	st, err := sess.AcceptStream()
	if err != nil {
		t.Fatalf("AcceptStream: %v", err)
	}
	if got := sess.ActiveStreamCount(); got != 1 {
		t.Fatalf("expected 1 active stream, got %d", got)
	}

	// Overflow the per-stream receive window (MuxStreamWindowBytes*2) without reading from st.
	chunk := bytes.Repeat([]byte("A"), MuxMaxFramePayload)
	dataFrame, err := EncodeMuxFrame(1, MuxFrameData, chunk)
	if err != nil {
		t.Fatalf("EncodeMuxFrame DATA: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		totalFrames := (MuxStreamWindowBytes*2)/MuxMaxFramePayload + 2
		for i := 0; i < totalFrames; i++ {
			if err := sess.FeedTx(dataFrame); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("FeedTx returned unexpected error on window overflow: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FeedTx deadlocked on stream receive window overflow")
	}

	if got := sess.ActiveStreamCount(); got != 0 {
		t.Fatalf("expected stream to be removed after overflow reset, got %d active", got)
	}
	buf := make([]byte, 16)
	if _, err := st.Read(buf); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on reset stream, got %v", err)
	}
	rxBuf := make([]byte, 64)
	n, err := sess.ReadRx(rxBuf, 100*time.Millisecond)
	if err != nil || n < MuxHeaderBytes {
		t.Fatalf("expected RST frame in rx queue, got n=%d err=%v", n, err)
	}
	if rxBuf[4] != MuxFrameRst {
		t.Fatalf("expected MuxFrameRst (%d), got frame type %d", MuxFrameRst, rxBuf[4])
	}
}

func TestProxyChunkedUpstreamKeepAliveAndPercentEncodedPath(t *testing.T) {
	var seenRawPath atomic.Value
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRawPath.Store(r.URL.EscapedPath())
		w.Header().Set("Content-Type", "text/plain")
		fl, ok := w.(http.Flusher)
		if !ok {
			t.Error("ResponseWriter does not implement http.Flusher")
			return
		}
		if _, err := io.WriteString(w, "chunk1:"); err != nil {
			t.Errorf("write chunk1: %v", err)
			return
		}
		fl.Flush()
		if _, err := io.WriteString(w, r.URL.Path); err != nil {
			t.Errorf("write chunk2: %v", err)
			return
		}
		fl.Flush()
	}))
	defer upSrv.Close()

	upURL, err := url.Parse(upSrv.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	dir := t.TempDir()
	polPath := filepath.Join(dir, "proxy-policy.json")
	polJSON := `{
  "version": 1,
  "default_action": "deny",
  "allow_loopback": true,
  "rules": [
    {
      "id": "allow-loopback-get",
      "action": "allow",
      "schemes": ["http"],
      "hosts": ["127.0.0.1"],
      "ports": [` + upURL.Port() + `],
      "methods": ["GET"],
      "paths": {"prefix": ["/allowed"]}
    }
  ]
}`
	if err := os.WriteFile(polPath, []byte(polJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := NewBridge(Options{
		SockPath:   filepath.Join(dir, "proxy.sock"),
		PolicyPath: polPath,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
			go b.ServeConn(c)
		}
	}()

	proxyURL, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		MaxIdleConns:    1,
		MaxConnsPerHost: 1,
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 3 * time.Second}

	// First chunked response with percent-encoded %20 in path.
	r1, err := cli.Get(upSrv.URL + "/allowed/my%20file.txt")
	if err != nil {
		t.Fatalf("first chunked GET failed: %v", err)
	}
	body1, err := io.ReadAll(r1.Body)
	if err != nil {
		t.Fatalf("read first chunked body: %v", err)
	}
	if err := r1.Body.Close(); err != nil {
		t.Fatalf("close first body: %v", err)
	}
	if got := seenRawPath.Load(); got != "/allowed/my%20file.txt" {
		t.Fatalf("expected upstream escaped path /allowed/my%%20file.txt, got %v", got)
	}
	if string(body1) != "chunk1:/allowed/my file.txt" {
		t.Fatalf("unexpected chunked body1: %q", string(body1))
	}

	// Second request reuses the keep-alive connection and must not hang.
	r2, err := cli.Get(upSrv.URL + "/allowed/second")
	if err != nil {
		t.Fatalf("second keep-alive GET failed: %v", err)
	}
	body2, err := io.ReadAll(r2.Body)
	if err != nil {
		t.Fatalf("read second chunked body: %v", err)
	}
	if err := r2.Body.Close(); err != nil {
		t.Fatalf("close second body: %v", err)
	}
	if string(body2) != "chunk1:/allowed/second" {
		t.Fatalf("unexpected chunked body2: %q", string(body2))
	}
}

func TestProxyKeepAliveSequentialBodiesNoOverRead(t *testing.T) {
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upstream request body: %v", err)
			return
		}
		if _, err := io.WriteString(w, "echo:"+string(data)); err != nil {
			t.Errorf("write echo response: %v", err)
		}
	}))
	defer upSrv.Close()

	upURL, err := url.Parse(upSrv.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}
	dir := t.TempDir()
	polPath := filepath.Join(dir, "proxy-policy.json")
	polJSON := `{
  "version": 1,
  "default_action": "deny",
  "allow_loopback": true,
  "rules": [
    {
      "id": "allow-loopback-post",
      "action": "allow",
      "schemes": ["http"],
      "hosts": ["127.0.0.1"],
      "ports": [` + upURL.Port() + `],
      "methods": ["POST"],
      "allow_request_body": true,
      "paths": {"allow_any_path": true}
    }
  ]
}`
	if err := os.WriteFile(polPath, []byte(polJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := NewBridge(Options{
		SockPath:   filepath.Join(dir, "proxy.sock"),
		PolicyPath: polPath,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	clientConn, serverConn := net.Pipe()
	defer func() {
		// Ignore close error on test pipe teardown.
		_ = clientConn.Close()
	}()
	go b.ServeConn(serverConn)

	// Send two sequential POST requests (Content-Length then chunked) over one connection.
	rawReqs := "POST " + upSrv.URL + "/one HTTP/1.1\r\n" +
		"Host: " + upURL.Host + "\r\n" +
		"Content-Length: 5\r\n\r\n" +
		"hello" +
		"POST " + upSrv.URL + "/two HTTP/1.1\r\n" +
		"Host: " + upURL.Host + "\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Connection: close\r\n\r\n" +
		"5\r\nworld\r\n0\r\n\r\n"

	writeDone := make(chan error, 1)
	go func() {
		_, wErr := io.WriteString(clientConn, rawReqs)
		writeDone <- wErr
	}()

	br := bufio.NewReader(clientConn)
	resp1, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("ReadResponse 1: %v", err)
	}
	b1, err := io.ReadAll(resp1.Body)
	if err != nil {
		t.Fatalf("read resp1 body: %v", err)
	}
	if err := resp1.Body.Close(); err != nil {
		t.Fatalf("close resp1 body: %v", err)
	}
	if string(b1) != "echo:hello" {
		t.Fatalf("expected echo:hello, got %q", string(b1))
	}

	resp2, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("ReadResponse 2: %v", err)
	}
	b2, err := io.ReadAll(resp2.Body)
	if err != nil {
		t.Fatalf("read resp2 body: %v", err)
	}
	if err := resp2.Body.Close(); err != nil {
		t.Fatalf("close resp2 body: %v", err)
	}
	if string(b2) != "echo:world" {
		t.Fatalf("expected echo:world, got %q", string(b2))
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("write raw requests: %v", err)
	}
}

func TestProxyPassthroughSNIEnforcement(t *testing.T) {
	// Mint a TLS server cert for pass.example using EphemeralCA.
	srvCA, err := NewEphemeralCA()
	if err != nil {
		t.Fatalf("NewEphemeralCA: %v", err)
	}
	srvCert, err := srvCA.LeafCertForHost("pass.example")
	if err != nil {
		t.Fatalf("LeafCertForHost: %v", err)
	}
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*srvCert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() {
		// Ignore close error on test TLS listener teardown.
		_ = tlsLn.Close()
	}()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() {
					// Ignore close error on test TLS conn teardown.
					_ = conn.Close()
				}()
				// Ignore write error when a mismatched-SNI client disconnects before handshake finishes.
				_, _ = io.WriteString(conn, "passthrough-ok")
			}(c)
		}
	}()
	_, upPort, err := net.SplitHostPort(tlsLn.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	dir := t.TempDir()
	polPath := filepath.Join(dir, "proxy-policy.json")
	polJSON := `{
  "version": 1,
  "default_action": "deny",
  "allow_loopback": true,
  "rules": [
    {
      "id": "allow-pass",
      "action": "allow",
      "hosts": ["pass.example"],
      "ports": [` + upPort + `],
      "tls_mode": "passthrough",
      "paths": {"allow_any_path": true}
    }
  ]
}`
	if err := os.WriteFile(polPath, []byte(polJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := NewBridge(Options{
		SockPath:   filepath.Join(dir, "proxy.sock"),
		PolicyPath: polPath,
		LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
			go b.ServeConn(c)
		}
	}()

	srvPool := x509.NewCertPool()
	if !srvPool.AppendCertsFromPEM(srvCA.CertPEM()) {
		t.Fatal("failed to parse test server CA PEM")
	}

	dialConnect := func(sni string) ([]byte, error) {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			return nil, err
		}
		defer func() {
			// Ignore close error on test dial conn teardown.
			_ = c.Close()
		}()
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return nil, err
		}
		reqStr := "CONNECT pass.example:" + upPort + " HTTP/1.1\r\nHost: pass.example:" + upPort + "\r\n\r\n"
		if _, err := io.WriteString(c, reqStr); err != nil {
			return nil, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, errors.New("connect rejected")
		}
		tc := tls.Client(c, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: sni,
			RootCAs:    srvPool,
		})
		if err := tc.Handshake(); err != nil {
			return nil, err
		}
		return io.ReadAll(tc)
	}

	// Matching SNI succeeds.
	got, err := dialConnect("pass.example")
	if err != nil {
		t.Fatalf("matching SNI passthrough failed: %v", err)
	}
	if string(got) != "passthrough-ok" {
		t.Fatalf("expected passthrough-ok, got %q", string(got))
	}

	// Mismatched SNI is rejected by the passthrough SNI check.
	if _, err := dialConnect("other.example"); err == nil {
		t.Fatal("expected mismatched SNI passthrough to fail")
	}
}

func TestProxyPrivateIPConfirmation(t *testing.T) {
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.WriteString(w, "private-ok"); err != nil {
			t.Errorf("write private upstream response: %v", err)
		}
	}))
	defer upSrv.Close()
	upURL, err := url.Parse(upSrv.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}

	dir := t.TempDir()
	sockPath := filepath.Join(dir, "proxy.sock")
	polPath := filepath.Join(dir, "proxy-policy.json")
	polJSON := `{
  "version": 1,
  "default_action": "deny",
  "allow_loopback": false,
  "rules": [
    {
      "id": "allow-internal-example",
      "action": "allow",
      "schemes": ["http"],
      "hosts": ["internal.example"],
      "ports": [` + upURL.Port() + `],
      "methods": ["GET"],
      "paths": {"prefix": ["/check"]}
    }
  ]
}`
	if err := os.WriteFile(polPath, []byte(polJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := NewBridge(Options{
		SockPath:   sockPath,
		PolicyPath: polPath,
		LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()
	if err := b.StartControlSocket(); err != nil {
		t.Fatalf("StartControlSocket: %v", err)
	}

	ctrlConn, err := DialControl(sockPath)
	if err != nil {
		t.Fatalf("DialControl: %v", err)
	}
	defer func() {
		// Ignore close error on test control conn teardown.
		_ = ctrlConn.Close()
	}()
	if _, err := remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{Op: "attach"}, proxyControlMaxFrame); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := remoteproto.ReadFrame(ctrlConn, proxyControlMaxFrame); err != nil {
		t.Fatal(err)
	}

	var confirmCalls atomic.Int32
	go func() {
		for {
			_, raw, _, err := remoteproto.ReadFrame(ctrlConn, proxyControlMaxFrame)
			if err != nil {
				return
			}
			var m remoteproto.ProxyBridgeMessage
			if err := remoteproto.DecodeStrict(raw, &m); err != nil {
				return
			}
			if m.Op == "private_ip_confirm" && m.PrivateIPConfirm != nil {
				n := confirmCalls.Add(1)
				dec := &remoteproto.ProxyDecisionPayload{
					ReqID: m.PrivateIPConfirm.ReqID,
					Allow: n >= 2,
				}
				if n >= 2 {
					dec.Reason = "session"
				}
				if _, wErr := remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{
					Op:       "private_ip_decision",
					Decision: dec,
				}, proxyControlMaxFrame); wErr != nil {
					return
				}
			}
		}
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
			go b.ServeConn(c)
		}
	}()

	proxyURL, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	targetURL := "http://internal.example:" + upURL.Port() + "/check"

	// 1st call: broker denies private IP -> 403.
	r1, err := cli.Get(targetURL)
	if err != nil {
		t.Fatalf("1st GET failed: %v", err)
	}
	if err := r1.Body.Close(); err != nil {
		t.Fatalf("close r1 body: %v", err)
	}
	if r1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on denied private IP, got %d", r1.StatusCode)
	}

	// 2nd call: broker approves for session -> 200.
	r2, err := cli.Get(targetURL)
	if err != nil {
		t.Fatalf("2nd GET failed: %v", err)
	}
	body2, err := io.ReadAll(r2.Body)
	if err != nil {
		t.Fatalf("read r2 body: %v", err)
	}
	if err := r2.Body.Close(); err != nil {
		t.Fatalf("close r2 body: %v", err)
	}
	if r2.StatusCode != http.StatusOK || string(body2) != "private-ok" {
		t.Fatalf("expected 200 private-ok, got status=%d body=%q", r2.StatusCode, string(body2))
	}

	// 3rd call: cached in confirmedIPs, so no additional broker prompt.
	r3, err := cli.Get(targetURL)
	if err != nil {
		t.Fatalf("3rd GET failed: %v", err)
	}
	if err := r3.Body.Close(); err != nil {
		t.Fatalf("close r3 body: %v", err)
	}
	if r3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on cached private IP, got %d", r3.StatusCode)
	}
	if got := confirmCalls.Load(); got != 2 {
		t.Fatalf("expected 2 private_ip_confirm prompts total, got %d", got)
	}
}

func TestProxyFUSENodesAndShutdownSafety(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "proxy-policy.json")
	if err := os.WriteFile(polPath, []byte(`{"version": 1, "default_action": "deny"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := NewBridge(Options{
		SockPath:   filepath.Join(dir, "proxy.sock"),
		PolicyPath: polPath,
		GuestUID:   1000,
		GuestGID:   1000,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}

	ctx := context.Background()
	var attr fuse.AttrOut

	// Root node Getattr and Readdir.
	root := &proxyRootNode{b: b}
	if errno := root.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFDIR|0o555 {
		t.Fatalf("root.Getattr failed: errno=%v mode=%o", errno, attr.Mode)
	}
	ds, errno := root.Readdir(ctx)
	if errno != 0 || ds == nil {
		t.Fatalf("root.Readdir failed: errno=%v", errno)
	}

	// Bin dir node.
	binDir := &proxyBinDirNode{b: b}
	if errno := binDir.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFDIR|0o555 {
		t.Fatalf("binDir.Getattr failed: errno=%v", errno)
	}
	if _, errno := binDir.Readdir(ctx); errno != 0 {
		t.Fatalf("binDir.Readdir failed: errno=%v", errno)
	}

	// Static file node (ca.crt).
	caNode := &proxyStaticFileNode{b: b, data: b.ca.CertPEM(), mode: 0o444}
	if errno := caNode.Getattr(ctx, nil, &attr); errno != 0 || attr.Size != uint64(len(b.ca.CertPEM())) {
		t.Fatalf("caNode.Getattr failed: errno=%v size=%d", errno, attr.Size)
	}
	if _, _, errno := caNode.Open(ctx, syscall.O_WRONLY); errno != syscall.EACCES {
		t.Fatalf("expected EACCES on write open of static file, got %v", errno)
	}
	fh, _, errno := caNode.Open(ctx, syscall.O_RDONLY)
	if errno != 0 {
		t.Fatalf("caNode.Open failed: errno=%v", errno)
	}
	rh := fh.(*readerAtHandle)
	res, errno := rh.Read(ctx, make([]byte, 32), 0)
	if errno != 0 || res == nil {
		t.Fatalf("caNode.Read failed: errno=%v", errno)
	}

	// Mux dir node and mux tx/rx nodes.
	muxDir := &proxyMuxDirNode{b: b}
	if errno := muxDir.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFDIR|0o700 {
		t.Fatalf("muxDir.Getattr failed: errno=%v", errno)
	}
	if _, errno := muxDir.Readdir(ctx); errno != 0 {
		t.Fatalf("muxDir.Readdir failed: errno=%v", errno)
	}

	txNode := &proxyMuxNode{b: b, isTx: true}
	rxNode := &proxyMuxNode{b: b, isTx: false}
	if errno := txNode.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFREG|0o200 {
		t.Fatalf("txNode.Getattr failed: errno=%v", errno)
	}
	if errno := rxNode.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFREG|0o400 {
		t.Fatalf("rxNode.Getattr failed: errno=%v", errno)
	}

	// Setattr with nil fh allows normal chmod and rejects UID/GID/SUID.
	inNormal := &fuse.SetAttrIn{}
	inNormal.Valid = fuse.FATTR_MODE
	inNormal.Mode = 0o600
	if errno := txNode.Setattr(ctx, nil, inNormal, &attr); errno != 0 {
		t.Fatalf("txNode.Setattr normal mode failed: errno=%v", errno)
	}
	inUID := &fuse.SetAttrIn{}
	inUID.Valid = fuse.FATTR_UID
	if errno := txNode.Setattr(ctx, nil, inUID, &attr); errno != syscall.EPERM {
		t.Fatalf("expected EPERM on UID Setattr, got %v", errno)
	}
	inSUID := &fuse.SetAttrIn{}
	inSUID.Valid = fuse.FATTR_MODE
	inSUID.Mode = syscall.S_ISUID | 0o600
	if errno := txNode.Setattr(ctx, nil, inSUID, &attr); errno != syscall.EPERM {
		t.Fatalf("expected EPERM on SUID Setattr, got %v", errno)
	}

	// Open checks access mode and single-open EBUSY.
	if _, _, errno := txNode.Open(ctx, syscall.O_RDONLY); errno != syscall.EACCES {
		t.Fatalf("expected EACCES on tx O_RDONLY, got %v", errno)
	}
	if _, _, errno := rxNode.Open(ctx, syscall.O_WRONLY); errno != syscall.EACCES {
		t.Fatalf("expected EACCES on rx O_WRONLY, got %v", errno)
	}
	txFH, _, errno := txNode.Open(ctx, syscall.O_WRONLY)
	if errno != 0 {
		t.Fatalf("txNode.Open failed: errno=%v", errno)
	}
	if _, _, errno := txNode.Open(ctx, syscall.O_WRONLY); errno != syscall.EBUSY {
		t.Fatalf("expected EBUSY on second tx Open, got %v", errno)
	}
	rxFH, _, errno := rxNode.Open(ctx, syscall.O_RDONLY)
	if errno != 0 {
		t.Fatalf("rxNode.Open failed: errno=%v", errno)
	}

	txH := txFH.(*proxyMuxHandle)
	rxH := rxFH.(*proxyMuxHandle)
	ka, err := EncodeMuxFrame(0, MuxFrameKeepalive, nil)
	if err != nil {
		t.Fatalf("EncodeMuxFrame: %v", err)
	}
	if n, errno := txH.Write(ctx, ka, 0); errno != 0 || int(n) != len(ka) {
		t.Fatalf("txH.Write keepalive failed: n=%d errno=%v", n, errno)
	}
	if _, errno := rxH.Write(ctx, ka, 0); errno != syscall.EBADF {
		t.Fatalf("expected EBADF on rxH.Write, got %v", errno)
	}
	if _, errno := txH.Read(ctx, make([]byte, 32), 0); errno != syscall.EBADF {
		t.Fatalf("expected EBADF on txH.Read, got %v", errno)
	}

	// Close the bridge and then run Release to verify shutdown does not deadlock or spawn a new mux.
	closeDone := make(chan struct{})
	go func() {
		b.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Bridge.Close deadlocked")
	}
	if errno := txH.Release(ctx); errno != 0 {
		t.Fatalf("txH.Release after Close failed: %v", errno)
	}
	if errno := rxH.Release(ctx); errno != 0 {
		t.Fatalf("rxH.Release after Close failed: %v", errno)
	}
	if _, _, errno := txNode.Open(ctx, syscall.O_WRONLY); errno != syscall.EIO {
		t.Fatalf("expected EIO on Open after Close, got %v", errno)
	}
}

func TestProxyQueryStatus(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "proxy.sock")
	polPath := filepath.Join(dir, "proxy-policy.json")
	if err := os.WriteFile(polPath, []byte(`{"version": 1, "default_action": "deny"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := NewBridge(Options{
		SockPath:   sockPath,
		PolicyPath: polPath,
		NetMode:    "proxy",
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()
	if err := b.StartControlSocket(); err != nil {
		t.Fatalf("StartControlSocket: %v", err)
	}

	st1, err := QueryStatus(sockPath)
	if err != nil {
		t.Fatalf("QueryStatus before attach: %v", err)
	}
	if st1.Attached || st1.NetMode != "proxy" || st1.PolicyPath != polPath {
		t.Fatalf("unexpected initial status: %+v", st1)
	}

	// Attach a broker and add one allow and one deny session rule.
	ctrlConn, err := DialControl(sockPath)
	if err != nil {
		t.Fatalf("DialControl: %v", err)
	}
	defer func() {
		// Ignore close error on test control conn teardown.
		_ = ctrlConn.Close()
	}()
	if _, err := remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{Op: "attach"}, proxyControlMaxFrame); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := remoteproto.ReadFrame(ctrlConn, proxyControlMaxFrame); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{
		Op:          "session_rule",
		SessionRule: &remoteproto.ProxySessionRulePayload{Action: "allow", Host: "example.com"},
	}, proxyControlMaxFrame); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{
		Op:          "session_rule",
		SessionRule: &remoteproto.ProxySessionRulePayload{Action: "deny", Host: "bad.example"},
	}, proxyControlMaxFrame); err != nil {
		t.Fatal(err)
	}

	// Poll briefly until the control goroutine applies both session rules.
	deadline := time.Now().Add(2 * time.Second)
	for {
		st2, err := QueryStatus(sockPath)
		if err != nil {
			t.Fatalf("QueryStatus after attach: %v", err)
		}
		if st2.Attached && st2.SessionAllows == 1 && st2.SessionDenies == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status did not reflect session rules in time: %+v", st2)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
