package remoteproto

import (
	"strings"
	"testing"
)

func TestStreamRedactorSplitSecretAndPEM(t *testing.T) {
	red, err := NewRedactor(true, nil)
	if err != nil {
		t.Fatal(err)
	}
	sr := NewStreamRedactor(red)

	// Split AWS key across two chunks with FlushIdle in between.
	out1 := sr.Write([]byte("key=AKIA"))
	outIdle := sr.FlushIdle()
	if len(out1) != 0 || len(outIdle) != 0 {
		t.Fatalf("expected partial secret prefix to be held back, got %q / %q", out1, outIdle)
	}
	out2 := sr.Write([]byte("IOSFODNN7EXAMPLE\n"))
	if strings.Contains(string(out2), "AKIAIOSFODNN7EXAMPLE") || !strings.Contains(string(out2), "[REDACTED:AWS_KEY]") {
		t.Fatalf("expected redacted AWS key, got %q", out2)
	}

	// Split multiline PEM private key across chunks.
	pemBegin := "-----BEGIN " + "RSA PRIVATE KEY-----\n"
	pemEnd := "-----END " + "RSA PRIVATE KEY-----\n"
	p1 := sr.Write([]byte(pemBegin + "MIIEpAIBAAKCAQEA"))
	p2 := sr.FlushIdle()
	p3 := sr.Write([]byte("SECRETBASE64LINE\n" + pemEnd + "after\n"))
	combined := string(p1) + string(p2) + string(p3) + string(sr.Close())
	if strings.Contains(combined, "MIIEpAIBAAKCAQEA") || strings.Contains(combined, "SECRETBASE64LINE") {
		t.Fatalf("PEM private key leaked: %q", combined)
	}
	if !strings.Contains(combined, "[REDACTED:PRIVATE_KEY]") || !strings.Contains(combined, "after\n") {
		t.Fatalf("expected redacted placeholder and trailing line, got %q", combined)
	}
	if sr.RedactedCount() < 2 {
		t.Fatalf("expected at least 2 redactions, got %d", sr.RedactedCount())
	}
}
