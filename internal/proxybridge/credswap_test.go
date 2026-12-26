package proxybridge

import (
	"net"
	"net/http"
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
		_ = c1.Close()
		_ = c2.Close()
	}()
	closed := false
	id := b.registerActiveStream("https", "api.github.com", 443, func() {
		closed = true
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
