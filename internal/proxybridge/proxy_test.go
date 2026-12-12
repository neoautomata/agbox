package proxybridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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
	"testing"
	"time"

	"agbox/internal/remoteproto"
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
			_ = st.Close()
		}()
		_, _ = io.Copy(st, st)
	}()

	cli, err := guestMux.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	payload := strings.Repeat("hello-mux-stream-", 1000)
	go func() {
		_, _ = io.WriteString(cli, payload)
		_ = cli.CloseWrite()
	}()
	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	_ = cli.Close()
	if string(got) != payload {
		t.Fatalf("mux echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	<-echoDone
}

func TestProxyPreDNSDenyAndMITMPathEnforcement(t *testing.T) {
	// Start an upstream HTTPS server on loopback.
	upSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "upstream:"+r.URL.Path)
	}))
	defer upSrv.Close()

	upURL, _ := url.Parse(upSrv.URL)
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
	_, _ = io.WriteString(c, "CONNECT secret.exfil.example:443 HTTP/1.1\r\nHost: secret.exfil.example:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	_ = c.Close()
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
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	cli := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: caPool,
			},
		},
	}

	// Allowed path succeeds through MITM.
	r1, err := cli.Get(upSrv.URL + "/allowed/items")
	if err != nil {
		t.Fatalf("GET /allowed/items failed: %v", err)
	}
	body1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK || string(body1) != "upstream:/allowed/items" {
		t.Fatalf("unexpected response for /allowed/items: status=%d body=%q", r1.StatusCode, string(body1))
	}

	// Disallowed path is denied with 403.
	r2, err := cli.Get(upSrv.URL + "/secret/key")
	if err != nil {
		t.Fatalf("GET /secret/key failed: %v", err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for /secret/key, got %d", r2.StatusCode)
	}
}

func TestProxyBrokerPhase1AndPhase2ResponseReview(t *testing.T) {
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "token=AKIAIOSFODNN7EXAMPLE ok")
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
				_, _ = remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{
					Op: "decision",
					Decision: &remoteproto.ProxyDecisionPayload{
						ReqID:          m.Ask.ReqID,
						Allow:          true,
						ReviewResponse: true,
					},
				}, proxyControlMaxFrame)
			case "resp_review":
				gotBody, _ := base64.StdEncoding.DecodeString(m.ResponseReview.BodyB64)
				if strings.Contains(string(gotBody), "AKIAIOSFODNN7EXAMPLE") {
					t.Errorf("expected auto-redaction before Phase 2 review, got %q", string(gotBody))
				}
				edited := base64.StdEncoding.EncodeToString([]byte("reviewed-and-approved"))
				_, _ = remoteproto.WriteFrame(ctrlConn, "proxy", &remoteproto.ProxyBridgeMessage{
					Op: "resp_decision",
					ResponseDecision: &remoteproto.ProxyResponseDecisionPayload{
						ReqID:         m.ResponseReview.ReqID,
						Approve:       true,
						BodyEdited:    true,
						EditedBodyB64: edited,
					},
				}, proxyControlMaxFrame)
			}
		}
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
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

	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := cli.Get(upSrv.URL + "/data")
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "reviewed-and-approved" {
		t.Fatalf("unexpected reviewed response: status=%d body=%q", resp.StatusCode, string(body))
	}
}
