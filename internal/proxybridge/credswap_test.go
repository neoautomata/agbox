package proxybridge

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialSwapperApplyAndScrub(t *testing.T) {
	ph, err := GeneratePlaceholder()
	if err != nil {
		t.Fatalf("GeneratePlaceholder: %v", err)
	}
	if !strings.HasPrefix(ph, "agbox-cred-") {
		t.Fatalf("unexpected placeholder prefix: %q", ph)
	}
	cs, err := NewCredentialSwapper([]CredentialBinding{
		{
			ID:          "gh",
			EnvVar:      "GITHUB_TOKEN",
			Placeholder: ph,
			Secret:      "ghp_RealSecretTokenValue987654",
			Hosts:       []string{"api.github.com"},
			Header:      "Authorization",
			Format:      "Bearer {secret}",
		},
	})
	if err != nil {
		t.Fatalf("NewCredentialSwapper: %v", err)
	}

	// Valid HTTPS swap.
	hdr := http.Header{"Authorization": []string{"Bearer " + ph}}
	swapped, err := cs.ApplyRequest("https", "api.github.com", "/user", "", hdr, nil)
	if err != nil || !swapped {
		t.Fatalf("ApplyRequest valid: swapped=%t err=%v", swapped, err)
	}
	if got := hdr.Get("Authorization"); got != "Bearer ghp_RealSecretTokenValue987654" {
		t.Fatalf("Authorization = %q, want substituted secret", got)
	}

	// Reject plain HTTP.
	hdrHTTP := http.Header{"Authorization": []string{"Bearer " + ph}}
	if _, err := cs.ApplyRequest("http", "api.github.com", "/user", "", hdrHTTP, nil); err == nil {
		t.Fatal("expected error for plain HTTP credential swap")
	}

	// Reject wrong host.
	hdrWrongHost := http.Header{"Authorization": []string{"Bearer " + ph}}
	if _, err := cs.ApplyRequest("https", "evil.example", "/user", "", hdrWrongHost, nil); err == nil {
		t.Fatal("expected error for wrong host")
	}

	// Reject wrong header.
	hdrWrongHdr := http.Header{"X-Other": []string{ph}}
	if _, err := cs.ApplyRequest("https", "api.github.com", "/user", "", hdrWrongHdr, nil); err == nil {
		t.Fatal("expected error for wrong header")
	}

	// Reject placeholder in URL or body.
	if _, err := cs.ApplyRequest("https", "api.github.com", "/"+ph, "", http.Header{}, nil); err == nil {
		t.Fatal("expected error for placeholder in URL path")
	}
	if _, err := cs.ApplyRequest("https", "api.github.com", "/user", "", http.Header{}, []byte("tok="+ph)); err == nil {
		t.Fatal("expected error for placeholder in body")
	}

	// Reject double-slash path before swap.
	hdrSlash := http.Header{"Authorization": []string{ph}}
	if _, err := cs.ApplyRequest("https", "api.github.com", "//user", "", hdrSlash, nil); err == nil {
		t.Fatal("expected error for double-slash path")
	}

	// Response echo scrubbing.
	respHdr := http.Header{"X-Echo": []string{"got ghp_RealSecretTokenValue987654"}}
	scrubbed, mod, err := cs.ScrubResponse(respHdr, []byte("body ghp_RealSecretTokenValue987654 end"))
	if err != nil || !mod {
		t.Fatalf("ScrubResponse: mod=%t err=%v", mod, err)
	}
	if strings.Contains(respHdr.Get("X-Echo"), "RealSecret") || !strings.Contains(respHdr.Get("X-Echo"), ph) {
		t.Fatalf("header not scrubbed: %q", respHdr.Get("X-Echo"))
	}
	if strings.Contains(string(scrubbed), "RealSecret") || !strings.Contains(string(scrubbed), ph) {
		t.Fatalf("body not scrubbed: %q", string(scrubbed))
	}

	// Reject secret leaked in header name.
	badRespHdr := http.Header{"X-ghp_RealSecretTokenValue987654": []string{"1"}}
	if _, _, err := cs.ScrubResponse(badRespHdr, nil); err == nil {
		t.Fatal("expected error when secret appears in response header name")
	}
}

func TestBridgeLockAndRevokeActiveStreams(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	allowPol := `{"version":1,"default_action":"deny","rules":[{"id":"a1","action":"allow","hosts":["api.github.com"],"paths":{"allow_any_path":true}}]}`
	if err := os.WriteFile(polPath, []byte(allowPol), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	b, err := NewBridge(Options{
		MountPoint: filepath.Join(dir, "mnt"),
		SockPath:   filepath.Join(dir, "proxy.sock"),
		PolicyPath: polPath,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	c1, c2 := net.Pipe()
	defer func() {
		// Ignore pipe close errors during test teardown.
		_ = c1.Close()
		// Ignore pipe close errors during test teardown.
		_ = c2.Close()
	}()
	closed := false
	id := b.registerActiveStream("https", "api.github.com", 443, func() {
		closed = true
		// Ignore pipe close error during stream revocation.
		_ = c1.Close()
	})
	defer b.unregisterActiveStream(id)

	// Tightening the policy to deny api.github.com must revoke the active stream.
	denyPol := `{"version":1,"default_action":"deny","rules":[]}`
	if err := os.WriteFile(polPath, []byte(denyPol), 0o600); err != nil {
		t.Fatalf("write deny policy: %v", err)
	}
	revoked := b.RevokeDisallowedStreams()
	if revoked != 1 || !closed {
		t.Fatalf("RevokeDisallowedStreams: revoked=%d closed=%t, want 1/true", revoked, closed)
	}

	// Registering a stream while locked must invoke closeFn and return 0.
	b.SetLocked(true)
	lockedClosed := false
	if lockedID := b.registerActiveStream("https", "api.github.com", 443, func() {
		lockedClosed = true
	}); lockedID != 0 || !lockedClosed {
		t.Fatalf("registerActiveStream while locked: id=%d closed=%t, want 0/true", lockedID, lockedClosed)
	}
	b.SetLocked(false)

	// Test LockEgress / UnlockEgress over proxy.sock.
	if err := b.StartControlSocket(); err != nil {
		t.Fatalf("StartControlSocket: %v", err)
	}
	st, err := LockEgress(filepath.Join(dir, "proxy.sock"))
	if err != nil || !st.Locked {
		t.Fatalf("LockEgress: st=%+v err=%v", st, err)
	}
	st, err = UnlockEgress(filepath.Join(dir, "proxy.sock"))
	if err != nil || st.Locked {
		t.Fatalf("UnlockEgress: st=%+v err=%v", st, err)
	}
}

func TestTripwireTriggerLocksEgress(t *testing.T) {
	dir := t.TempDir()
	alertPath := filepath.Join(dir, "tripwire.alert")
	var alerted string
	b, err := NewBridge(Options{
		MountPoint:        filepath.Join(dir, "mnt"),
		SockPath:          filepath.Join(dir, "proxy.sock"),
		TripwireTokens:    []string{"AKIAZZZZ999988887777"},
		TripwireAlertPath: alertPath,
		OnTripwire: func(loc string) {
			alerted = loc
		},
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	if b.scanRequestTripwire("GET", "api.github.com", "/clean", "", http.Header{}, nil) {
		t.Fatal("clean request triggered tripwire")
	}
	if b.IsLocked() {
		t.Fatal("bridge locked on clean request")
	}

	hit := b.scanRequestTripwire("POST", "evil.example", "/exfil", "", http.Header{}, []byte("key=AKIAZZZZ999988887777"))
	if !hit {
		t.Fatal("expected tripwire hit on decoy token in body")
	}
	if !b.IsLocked() {
		t.Fatal("expected bridge to lock egress on tripwire hit")
	}
	if alerted == "" {
		t.Fatal("expected OnTripwire callback to fire")
	}
	if _, err := os.Stat(alertPath); err != nil {
		t.Fatalf("expected tripwire alert file at %s: %v", alertPath, err)
	}
}

func startLocalTestProxy(t *testing.T, b *Bridge) (*http.Client, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.ServeConn(c)
		}
	}()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(b.EphemeralCA().CertPEM())
	proxyURL, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("url.Parse proxy: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: pool,
			},
		},
	}
	return client, func() {
		client.CloseIdleConnections()
		// Ignore listener close error during test teardown.
		_ = ln.Close()
	}
}

func TestEndToEndHTTPSCredentialSwapScrubAndGzipRejection(t *testing.T) {
	const realSecret = "sk-ant-real-host-secret-99887766"
	ph, err := GeneratePlaceholder()
	if err != nil {
		t.Fatalf("GeneratePlaceholder: %v", err)
	}

	var gotHeader string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Api-Key")
		switch r.URL.Path {
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			// Ignore test upstream write error if client aborts early.
			_, _ = gz.Write([]byte("compressed " + realSecret))
			// Ignore test upstream gzip close error if client aborts early.
			_ = gz.Close()
			return
		case "/hdr-leak":
			// Go net/http canonicalizes this header name, so case-insensitive matching is required.
			w.Header().Set("X-"+realSecret, "1")
			// Ignore test upstream write error if client aborts early.
			_, _ = io.WriteString(w, "ok")
			return
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			// Ignore test upstream write error if client aborts early.
			_, _ = io.WriteString(w, "data: "+realSecret+"\n\n")
			return
		}
		// Deliberately echo the real secret back in both header and body.
		w.Header().Set("X-Debug-Echo", "seen="+realSecret)
		// Ignore test upstream write error if client aborts early.
		_, _ = io.WriteString(w, "echoed="+realSecret)
	}))
	defer upstream.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("url.Parse upstream: %v", err)
	}
	upPort := upURL.Port()

	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	pol := `{
		"version": 1,
		"default_action": "deny",
		"allow_loopback": true,
		"rules": [
			{"id": "allow-local", "action": "allow", "hosts": ["127.0.0.1", "evil.example"], "ports": [` + upPort + `], "paths": {"allow_any_path": true}}
		]
	}`
	if err := os.WriteFile(polPath, []byte(pol), 0o600); err != nil {
		t.Fatal(err)
	}

	upPool := x509.NewCertPool()
	upPool.AddCert(upstream.Certificate())

	// Use 127.0.0.1 as the target host because httptest.NewTLSServer mints a cert for 127.0.0.1.
	b, err := NewBridge(Options{
		MountPoint:      filepath.Join(dir, "mnt"),
		SockPath:        filepath.Join(dir, "proxy.sock"),
		PolicyPath:      polPath,
		UpstreamRootCAs: upPool,
		LookupIP: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		CredentialBindings: []CredentialBinding{
			{
				ID:          "local-tls",
				EnvVar:      "TEST_API_KEY",
				Placeholder: ph,
				Secret:      realSecret,
				Hosts:       []string{"127.0.0.1"},
				Header:      "X-Api-Key",
			},
		},
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()

	client, closeProxy := startLocalTestProxy(t, b)
	defer closeProxy()

	// 1. Valid HTTPS request swaps placeholder -> real secret and scrubs echoed secret in response.
	req, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+upPort+"/v1/test", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Header.Set("X-Api-Key", ph)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("io.ReadAll: %v", err)
	}
	// Ignore response body close error after reading full response.
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%q)", resp.StatusCode, string(body))
	}
	if gotHeader != realSecret {
		t.Fatalf("upstream got X-Api-Key=%q, want %q", gotHeader, realSecret)
	}
	if strings.Contains(string(body), realSecret) || !strings.Contains(string(body), ph) {
		t.Fatalf("response body not scrubbed: %q", string(body))
	}
	if strings.Contains(resp.Header.Get("X-Debug-Echo"), realSecret) || !strings.Contains(resp.Header.Get("X-Debug-Echo"), ph) {
		t.Fatalf("response header not scrubbed: %q", resp.Header.Get("X-Debug-Echo"))
	}

	// 2. Compressed response on credentialed request is rejected with 502.
	reqGz, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+upPort+"/gzip", nil)
	if err != nil {
		t.Fatalf("http.NewRequest gzip: %v", err)
	}
	reqGz.Header.Set("X-Api-Key", ph)
	respGz, err := client.Do(reqGz)
	if err != nil {
		t.Fatalf("HTTPS gzip request failed: %v", err)
	}
	// Ignore response body close error during test teardown.
	_ = respGz.Body.Close()
	if respGz.StatusCode != http.StatusBadGateway {
		t.Fatalf("gzip credentialed status = %d, want 502", respGz.StatusCode)
	}

	// 3. Upstream response with real secret in canonicalized header name is rejected with 502.
	reqHdrLeak, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+upPort+"/hdr-leak", nil)
	if err != nil {
		t.Fatalf("http.NewRequest hdr-leak: %v", err)
	}
	reqHdrLeak.Header.Set("X-Api-Key", ph)
	respHdrLeak, err := client.Do(reqHdrLeak)
	if err != nil {
		t.Fatalf("HTTPS hdr-leak request failed: %v", err)
	}
	// Ignore response body close error during test teardown.
	_ = respHdrLeak.Body.Close()
	if respHdrLeak.StatusCode != http.StatusBadGateway {
		t.Fatalf("hdr-leak status = %d, want 502", respHdrLeak.StatusCode)
	}

	// 4. Plain HTTP request carrying placeholder is rejected with 403.
	reqHTTP, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+upPort+"/v1/test", nil)
	if err != nil {
		t.Fatalf("http.NewRequest http: %v", err)
	}
	reqHTTP.Header.Set("X-Api-Key", ph)
	respHTTP, err := client.Do(reqHTTP)
	if err != nil {
		t.Fatalf("HTTP request failed: %v", err)
	}
	// Ignore response body close error during test teardown.
	_ = respHTTP.Body.Close()
	if respHTTP.StatusCode != http.StatusForbidden {
		t.Fatalf("plain HTTP placeholder status = %d, want 403", respHTTP.StatusCode)
	}

	// 5. Phase 2 review rejects unbuffered SSE on credentialed requests with 502.
	polReview := `{
		"version": 1,
		"default_action": "deny",
		"response_review": "always",
		"allow_loopback": true,
		"rules": [
			{"id": "allow-local", "action": "allow", "hosts": ["127.0.0.1"], "ports": [` + upPort + `], "paths": {"allow_any_path": true}}
		]
	}`
	if err := os.WriteFile(polPath, []byte(polReview), 0o600); err != nil {
		t.Fatal(err)
	}
	b.RevokeDisallowedStreams()
	reqSSE, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+upPort+"/sse", nil)
	if err != nil {
		t.Fatalf("http.NewRequest sse: %v", err)
	}
	reqSSE.Header.Set("X-Api-Key", ph)
	respSSE, err := client.Do(reqSSE)
	if err != nil {
		t.Fatalf("HTTPS sse request failed: %v", err)
	}
	// Ignore response body close error during test teardown.
	_ = respSSE.Body.Close()
	if respSSE.StatusCode != http.StatusBadGateway {
		t.Fatalf("SSE credentialed status = %d, want 502", respSSE.StatusCode)
	}
}

func TestEndToEndProxyTripwireAndLockUnlock(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Ignore test upstream write error if client aborts early.
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("url.Parse upstream: %v", err)
	}
	upPort := upURL.Port()

	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	pol := `{
		"version": 1,
		"default_action": "deny",
		"allow_loopback": true,
		"rules": [
			{"id": "allow-local", "action": "allow", "hosts": ["127.0.0.1"], "ports": [` + upPort + `], "paths": {"allow_any_path": true}, "allow_request_body": true}
		]
	}`
	if err := os.WriteFile(polPath, []byte(pol), 0o600); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "proxy.sock")
	alertPath := filepath.Join(dir, "tripwire.alert")

	b, err := NewBridge(Options{
		MountPoint:        filepath.Join(dir, "mnt"),
		SockPath:          sockPath,
		PolicyPath:        polPath,
		TripwireTokens:    []string{"AKIADECOY1234567890A"},
		TripwireAlertPath: alertPath,
	})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}
	defer b.Close()
	if err := b.StartControlSocket(); err != nil {
		t.Fatalf("StartControlSocket: %v", err)
	}

	client, closeProxy := startLocalTestProxy(t, b)
	defer closeProxy()

	// Clean request succeeds.
	resp, err := client.Get("http://127.0.0.1:" + upPort + "/clean")
	if err != nil {
		t.Fatalf("clean GET: %v", err)
	}
	// Ignore response body close error during test teardown.
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clean GET status = %d, want 200", resp.StatusCode)
	}

	// Request carrying tripwire token returns 403, writes alert, and locks egress.
	respHit, err := client.Post("http://127.0.0.1:"+upPort+"/leak", "text/plain", strings.NewReader("stolen=AKIADECOY1234567890A"))
	if err != nil {
		t.Fatalf("tripwire POST: %v", err)
	}
	// Ignore response body close error during test teardown.
	_ = respHit.Body.Close()
	if respHit.StatusCode != http.StatusForbidden {
		t.Fatalf("tripwire POST status = %d, want 403", respHit.StatusCode)
	}
	if _, err := os.Stat(alertPath); err != nil {
		t.Fatalf("tripwire.alert missing: %v", err)
	}

	// Subsequent clean request is now denied because egress is locked.
	respLocked, err := client.Get("http://127.0.0.1:" + upPort + "/clean-after-lock")
	if err != nil {
		t.Fatalf("locked GET: %v", err)
	}
	// Ignore response body close error during test teardown.
	_ = respLocked.Body.Close()
	if respLocked.StatusCode != http.StatusForbidden {
		t.Fatalf("locked GET status = %d, want 403", respLocked.StatusCode)
	}

	// UnlockEgress restores traffic.
	if _, err := UnlockEgress(sockPath); err != nil {
		t.Fatalf("UnlockEgress: %v", err)
	}
	respUnlocked, err := client.Get("http://127.0.0.1:" + upPort + "/clean-after-unlock")
	if err != nil {
		t.Fatalf("unlocked GET: %v", err)
	}
	// Ignore response body close error during test teardown.
	_ = respUnlocked.Body.Close()
	if respUnlocked.StatusCode != http.StatusOK {
		t.Fatalf("unlocked GET status = %d, want 200", respUnlocked.StatusCode)
	}

	// ReloadPolicy over proxy.sock succeeds and updates policy.
	if err := os.WriteFile(polPath, []byte(`{"version":1,"default_action":"deny","rules":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReloadPolicy(sockPath); err != nil {
		t.Fatalf("ReloadPolicy: %v", err)
	}
	respDenied, err := client.Get("http://127.0.0.1:" + upPort + "/after-reload")
	if err != nil {
		t.Fatalf("after-reload GET: %v", err)
	}
	// Ignore response body close error during test teardown.
	_ = respDenied.Body.Close()
	if respDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("after-reload status = %d, want 403", respDenied.StatusCode)
	}
}

func TestReadCredentialBindingsStdin(t *testing.T) {
	if got, err := readCredentialBindingsStdin(strings.NewReader("")); err != nil || len(got) != 0 {
		t.Fatalf("empty stdin: got=%v err=%v", got, err)
	}
	valid := `[{"id":"s1","env_var":"TOK","placeholder":"agbox-cred-1","secret":"real123456","hosts":["api.github.com"],"header":"Authorization"}]`
	got, err := readCredentialBindingsStdin(strings.NewReader(valid))
	if err != nil || len(got) != 1 || got[0].ID != "s1" {
		t.Fatalf("valid stdin: got=%v err=%v", got, err)
	}
	if _, err := readCredentialBindingsStdin(strings.NewReader("{bad json")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	oversized := strings.Repeat("a", maxCredStdinBytes+10)
	if _, err := readCredentialBindingsStdin(strings.NewReader(oversized)); err == nil {
		t.Fatal("expected error for oversized stdin")
	}
}
