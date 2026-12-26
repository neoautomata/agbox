package tripwire

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMatcherAhoCorasick(t *testing.T) {
	m := NewMatcher([]string{"AKIA1234567890ABCDEF", "sec_token_xyz_998877", "overlap_abc", "lap_abcd"})
	if m.Count() != 4 {
		t.Fatalf("Count = %d, want 4", m.Count())
	}

	if tok, ok := m.FindString("clean request payload with no secrets"); ok || tok != "" {
		t.Fatalf("unexpected match %q on clean text", tok)
	}
	if tok, ok := m.FindString("Authorization: Bearer sec_token_xyz_998877!"); !ok || tok != "sec_token_xyz_998877" {
		t.Fatalf("got (%q, %t), want sec_token_xyz_998877", tok, ok)
	}
	if tok, ok := m.FindString("xxoverlap_abcdyy"); !ok || (tok != "overlap_abc" && tok != "lap_abcd") {
		t.Fatalf("overlapping match failed: got (%q, %t)", tok, ok)
	}
}

func TestGenerateDecoyAWSPairAndScript(t *testing.T) {
	id, sec, err := GenerateDecoyAWSPair()
	if err != nil {
		t.Fatalf("GenerateDecoyAWSPair: %v", err)
	}
	if !strings.HasPrefix(id, "AKIA") || len(id) != 20 {
		t.Fatalf("unexpected decoy key ID %q", id)
	}
	if err := ValidateToken(id); err != nil {
		t.Fatalf("ValidateToken(id): %v", err)
	}
	if err := ValidateToken(sec); err != nil {
		t.Fatalf("ValidateToken(sec): %v", err)
	}
	script := BuildGuestDecoySetupScript(id, sec)
	low := strings.ToLower(script)
	for _, obvious := range []string{"canary", "honey", "decoy", "trap"} {
		if strings.Contains(low, obvious) {
			t.Errorf("guest decoy script must not contain obvious word %q", obvious)
		}
	}
	if !strings.Contains(script, "/home/agent/.aws/credentials") {
		t.Error("guest decoy script should plant /home/agent/.aws/credentials")
	}
}

func TestEnsureHostDecoyTokensRoundTrip(t *testing.T) {
	dir := t.TempDir()
	toks, err := EnsureHostDecoyTokens(dir)
	if err != nil {
		t.Fatalf("EnsureHostDecoyTokens: %v", err)
	}
	if len(toks) != 2 {
		t.Fatalf("len(toks) = %d, want 2", len(toks))
	}
	loaded, err := LoadTokensFile(filepath.Join(dir, TokensFileName))
	if err != nil {
		t.Fatalf("LoadTokensFile: %v", err)
	}
	if len(loaded) != 2 || loaded[0] != toks[0] || loaded[1] != toks[1] {
		t.Fatalf("loaded mismatch: got %v, want %v", loaded, toks)
	}
}

func TestValidateTokenBoundariesAndSymlinkRejection(t *testing.T) {
	badTokens := []string{
		"short",
		strings.Repeat("a", 257),
		"has space123",
		"has\ttab1234",
		"has/slash123",
		"has\"quote123",
		"has\\back123",
		"has<angle123",
	}
	for _, tok := range badTokens {
		if err := ValidateToken(tok); err == nil {
			t.Errorf("ValidateToken(%q): expected error, got nil", tok)
		}
	}
	if err := ValidateToken("ValidToken_12345678"); err != nil {
		t.Fatalf("ValidateToken valid failed: %v", err)
	}

	dir := t.TempDir()
	// Missing file returns nil, nil.
	if toks, err := LoadTokensFile(filepath.Join(dir, "missing.tokens")); err != nil || len(toks) != 0 {
		t.Fatalf("missing file: toks=%v err=%v", toks, err)
	}

	// Symlinked tokens file must be rejected by O_NOFOLLOW.
	realFile := filepath.Join(dir, "real.tokens")
	if err := os.WriteFile(realFile, []byte("ValidToken_12345678\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.tokens")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokensFile(linkPath); err == nil {
		t.Fatal("expected LoadTokensFile to reject symlink")
	}
}
