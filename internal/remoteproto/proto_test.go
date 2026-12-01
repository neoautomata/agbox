package remoteproto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestFrameRoundTripAndCap(t *testing.T) {
	var buf bytes.Buffer
	rawSent, err := WriteFrame(&buf, FrameHello, HelloPayload{
		ProtoVer: ProtocolVersion,
		Role:     "remote",
		User:     "ops",
		UID:      1000,
	}, PreAuthMaxFrameBytes)
	if err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}
	typ, payload, rawRecv, err := ReadFrame(&buf, PreAuthMaxFrameBytes)
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if typ != FrameHello {
		t.Fatalf("frame type = %q, want %q", typ, FrameHello)
	}
	if !bytes.Equal(rawSent, rawRecv) {
		t.Fatal("raw frame bytes differ between write and read")
	}
	var got HelloPayload
	if err := DecodeStrict(payload, &got); err != nil {
		t.Fatalf("DecodeStrict failed: %v", err)
	}
	if got.User != "ops" || got.UID != 1000 {
		t.Fatalf("unexpected decoded payload: %+v", got)
	}

	// Reject oversized frame BEFORE allocation.
	var hugeHdr [4]byte
	binary.BigEndian.PutUint32(hugeHdr[:], PreAuthMaxFrameBytes+1)
	if _, _, _, err := ReadFrame(bytes.NewReader(hugeHdr[:]), PreAuthMaxFrameBytes); err == nil {
		t.Fatal("expected error for oversized pre-auth frame")
	}

	// Reject zero-length frame.
	var zeroHdr [4]byte
	if _, _, _, err := ReadFrame(bytes.NewReader(zeroHdr[:]), PreAuthMaxFrameBytes); err == nil {
		t.Fatal("expected error for zero-length frame")
	}

	// Reject trailing JSON tokens inside one frame.
	trailing := []byte(`{"type":"ping"}{"extra":1}`)
	var trBuf bytes.Buffer
	var trHdr [4]byte
	binary.BigEndian.PutUint32(trHdr[:], uint32(len(trailing)))
	trBuf.Write(trHdr[:])
	trBuf.Write(trailing)
	if _, _, _, err := ReadFrame(&trBuf, PreAuthMaxFrameBytes); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("expected trailing JSON rejection, got %v", err)
	}

	// Reject unknown envelope field.
	unknownField := []byte(`{"type":"ping","extra":true}`)
	var ufBuf bytes.Buffer
	binary.BigEndian.PutUint32(trHdr[:], uint32(len(unknownField)))
	ufBuf.Write(trHdr[:])
	ufBuf.Write(unknownField)
	if _, _, _, err := ReadFrame(&ufBuf, PreAuthMaxFrameBytes); err == nil {
		t.Fatal("expected unknown envelope field rejection")
	}

	// Reject missing type.
	missingType := []byte(`{"payload":{}}`)
	var mtBuf bytes.Buffer
	binary.BigEndian.PutUint32(trHdr[:], uint32(len(missingType)))
	mtBuf.Write(trHdr[:])
	mtBuf.Write(missingType)
	if _, _, _, err := ReadFrame(&mtBuf, PreAuthMaxFrameBytes); err == nil {
		t.Fatal("expected missing frame type rejection")
	}
}

func TestDurationAndByteSizeParsers(t *testing.T) {
	durCases := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"60", 60 * time.Second, false},
		{"30s", 30 * time.Second, false},
		{"2m", 2 * time.Minute, false},
		{"0", 0, true},
		{"-5", 0, true},
		{"-10s", 0, true},
		{"9999999999999999999", 0, true},
		{"9223372037", 0, true},
		{"9223372036", 9223372036 * time.Second, false},
		{"abc", 0, true},
		{"", 0, true},
	}
	for _, tc := range durCases {
		got, err := ParseDurationOrSeconds(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseDurationOrSeconds(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("ParseDurationOrSeconds(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	sizeCases := []struct {
		in      string
		want    int
		wantErr string
	}{
		{"1024", 1024, ""},
		{"512B", 512, ""},
		{"256K", 256 * 1024, ""},
		{"4KB", 4 * 1024, ""},
		{"256KiB", 256 * 1024, ""},
		{"2M", 2 * 1024 * 1024, ""},
		{"3MB", 3 * 1024 * 1024, ""},
		{"2MiB", 2 * 1024 * 1024, ""},
		{"", 0, "must not be empty"},
		{"0", 0, "must be positive"},
		{"-1K", 0, "invalid byte size"},
		{"bad", 0, "invalid byte size"},
		{"2048M", 0, "exceeds supported range"},
		{"99999999999999999999999", 0, "exceeds supported range"},
	}
	for _, tc := range sizeCases {
		got, err := ParseByteSize(tc.in)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("ParseByteSize(%q) err=%v, want substring %q", tc.in, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseByteSize(%q) unexpected err=%v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseByteSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestVaudenayTLS13CommitRevealAndPinning(t *testing.T) {
	srvID, err := GenerateEphemeralIdentity("remote")
	if err != nil {
		t.Fatal(err)
	}
	cliID, err := GenerateEphemeralIdentity("host")
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := GenerateEphemeralIdentity("attacker")
	if err != nil {
		t.Fatal(err)
	}

	// Reject non-Ed25519 certificate (ECDSA).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ec"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ec"},
	}, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyPeerEd25519Cert([][]byte{ecDER}, nil); err == nil {
		t.Fatal("expected VerifyPeerEd25519Cert to reject ECDSA cert")
	}

	// Complete TLS 1.3 handshake over net.Pipe and check identical EKM and SAS.
	c1, c2 := net.Pipe()
	defer func() {
		// Closing an in-memory test pipe cannot fail in a meaningful way.
		_ = c1.Close()
	}()
	defer func() {
		// Closing an in-memory test pipe cannot fail in a meaningful way.
		_ = c2.Close()
	}()

	srvTLS := tls.Server(c1, ServerTLSConfig(srvID, nil))
	cliTLS := tls.Client(c2, ClientTLSConfig(cliID, nil))

	// Reject ExportPairingEKM before the TLS handshake completes.
	if _, err := ExportPairingEKM(cliTLS); err == nil {
		t.Fatal("expected ExportPairingEKM to fail before TLS handshake")
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srvTLS.Handshake()
	}()
	if err := cliTLS.Handshake(); err != nil {
		t.Fatalf("client TLS handshake failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server TLS handshake failed: %v", err)
	}

	ekmC, err := ExportPairingEKM(cliTLS)
	if err != nil {
		t.Fatal(err)
	}
	ekmS, err := ExportPairingEKM(srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ekmC, ekmS) {
		t.Fatal("exported EKM mismatch across TLS 1.3 peers")
	}

	rawHelloR := []byte(`{"type":"hello","payload":{"role":"remote"}}`)
	rawHelloH := []byte(`{"type":"hello","payload":{"role":"host"}}`)
	trC := ComputeTranscript(ekmC, cliID.DER, srvID.DER, rawHelloR, rawHelloH)
	trS := ComputeTranscript(ekmS, cliID.DER, srvID.DER, rawHelloR, rawHelloH)
	if trC != trS {
		t.Fatal("transcript mismatch")
	}

	// Changing one byte in rawHelloR changes the transcript (length-prefixed tamper check).
	tampered := ComputeTranscript(ekmC, cliID.DER, srvID.DER, append(rawHelloR, ' '), rawHelloH)
	if tampered == trC {
		t.Fatal("tampered hello produced identical transcript")
	}

	nH, err := RandomBytes32()
	if err != nil {
		t.Fatal(err)
	}
	nR, err := RandomBytes32()
	if err != nil {
		t.Fatal(err)
	}
	commit := ComputeCommit(nH, trC)
	if commit != ComputeCommit(nH, trS) {
		t.Fatal("commit mismatch")
	}
	sasC, sidC := DeriveSASAndSession(trC, nH, nR)
	sasS, sidS := DeriveSASAndSession(trS, nH, nR)
	if sasC != sasS || sidC != sidS {
		t.Fatalf("SAS/session mismatch: %s vs %s", sasC, sasS)
	}
	if len(sasC) != 14 || sasC[4] != '-' || sasC[9] != '-' {
		t.Fatalf("unexpected SAS format %q (want XXXX-XXXX-XXXX)", sasC)
	}

	// MITM grinding a different nonce or cert fails commit check.
	otherN, err := RandomBytes32()
	if err != nil {
		t.Fatal(err)
	}
	if ComputeCommit(otherN, trC) == commit {
		t.Fatal("different nonce matched commitment")
	}

	// Pinning rejects otherID.
	if _, _, err := VerifyPeerEd25519Cert([][]byte{otherID.DER}, &cliID.Fingerprint); err == nil {
		t.Fatal("expected pinned cert check to reject mismatched identity")
	}
}

func TestSanitizerAndJSONControlEscaping(t *testing.T) {
	// C0 ANSI CSI, CR overwrite, DEL, C1 CSI (U+009B), C1 OSC (U+009D), BiDi RLO (U+202E), invalid UTF-8.
	dirty := "ls\x1b[2J\rrm -rf /\x7f\u009b31m\u009d52;c;\u202esafe\xff"
	clean := SanitizeLine(dirty)
	for i := 0; i < len(clean); i++ {
		if clean[i] < 0x20 || clean[i] > 0x7E {
			t.Fatalf("SanitizeLine emitted non-printable byte 0x%02x in %q", clean[i], clean)
		}
	}
	if !strings.Contains(clean, `\x1b`) || !strings.Contains(clean, `\r`) || !strings.Contains(clean, `\u009b`) || !strings.Contains(clean, `\u202e`) {
		t.Fatalf("SanitizeLine did not visibly escape spoofing controls: %q", clean)
	}

	// EscapeJSONControls escapes DEL, C1, and BiDi runes in editor JSON buffers.
	rawJSON := []byte("{\"arg\":\"a\x7f\u009b\u202eb\"}")
	escaped := string(EscapeJSONControls(rawJSON))
	if strings.ContainsRune(escaped, '\x7f') || strings.ContainsRune(escaped, '\u009b') || strings.ContainsRune(escaped, '\u202e') {
		t.Fatalf("EscapeJSONControls left raw control runes: %q", escaped)
	}
	if !strings.Contains(escaped, `\u007f`) || !strings.Contains(escaped, `\u009b`) || !strings.Contains(escaped, `\u202e`) {
		t.Fatalf("EscapeJSONControls missing expected \\uXXXX escapes: %q", escaped)
	}

	if !IsBinary([]byte("abc\x00def")) {
		t.Error("expected NUL bytes to be detected as binary")
	}
	if !IsBinary([]byte{0xff, 0xfe}) {
		t.Error("expected invalid UTF-8 to be detected as binary")
	}
	if IsBinary([]byte("plain utf-8 text\n")) {
		t.Error("expected plain UTF-8 to be non-binary")
	}

	// ValidateSafeToken accepts printable ASCII and rejects whitespace, controls, non-ASCII, and BiDi bytes.
	if err := ValidateSafeToken("rule-1_ok"); err != nil {
		t.Errorf("expected printable ASCII token to pass, got %v", err)
	}
	for _, bad := range []string{"", "has space", "ctrl\x1fid", "del\x7fid", "caf\xc3\xa9", "bidi\u202eid", "raw\xff"} {
		if err := ValidateSafeToken(bad); err == nil {
			t.Errorf("expected ValidateSafeToken(%q) to fail", bad)
		}
	}
}

func TestRedactorBaselineAndTruncatedPEM(t *testing.T) {
	red, err := NewRedactor(true, []string{`CUSTOM-[0-9]{6}`})
	if err != nil {
		t.Fatalf("NewRedactor failed: %v", err)
	}

	sample := strings.Join([]string{
		"aws=AKIAIOSFODNN7EXAMPLE and temp=ASIAIOSFODNN7EXAMPLE",
		"gh=ghp_1234567890abcdefghijklmnopqrstuvwxyz",
		"ant=sk-ant-api03-1234567890abcdefghijklmnop",
		"jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"Authorization: Bearer supersecretbearertoken",
		"Cookie: session_id=abc123def456",
		"https://admin:hunter2@db.internal/app",
		`{"password": "my-db-password"}`,
		"custom=CUSTOM-987654",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890truncated_without_end",
	}, "\n")

	out, count := red.RedactString(sample)
	if count < 9 {
		t.Fatalf("expected >= 9 redactions, got %d (out=%s)", count, out)
	}
	leaks := []string{
		"MIIEowIBAAKCAQEA",
		"AKIAIOSFODNN7EXAMPLE",
		"ASIAIOSFODNN7EXAMPLE",
		"ghp_1234567890",
		"sk-ant-api03",
		"supersecretbearertoken",
		"session_id=abc123",
		"hunter2",
		"my-db-password",
		"CUSTOM-987654",
	}
	for _, leak := range leaks {
		if strings.Contains(out, leak) {
			t.Errorf("secret %q leaked after redaction: %s", leak, out)
		}
	}

	// Verify NUL bytes do not bypass secret redaction.
	nulPayload := []byte("bin\x00AKIAIOSFODNN7EXAMPLE\x00Authorization: Bearer topsecret999\n")
	redactedBin, binCount := red.RedactBytes(nulPayload)
	if binCount < 2 {
		t.Fatalf("expected >= 2 redactions in NUL payload, got %d (%q)", binCount, string(redactedBin))
	}
	if bytes.Contains(redactedBin, []byte("AKIAIOSFODNN7EXAMPLE")) || bytes.Contains(redactedBin, []byte("topsecret999")) {
		t.Fatalf("secret leaked across NUL byte boundary: %q", string(redactedBin))
	}

	// Verify already-redacted placeholder is not double-redacted with a stray trailing bracket.
	singleOut, singleCount := red.RedactString("password=AKIAIOSFODNN7EXAMPLE")
	if singleOut != "password=[REDACTED:AWS_KEY]" || singleCount != 1 {
		t.Fatalf("expected single clean redaction, got out=%q count=%d", singleOut, singleCount)
	}
	tokOut, tokCount := red.RedactString("password=ghp_1234567890abcdefghijklmnopqrstuvwxyz")
	if tokOut != "password=[REDACTED:TOKEN]" || tokCount != 1 {
		t.Fatalf("expected single clean token redaction, got out=%q count=%d", tokOut, tokCount)
	}
}

func TestPinnedTLS13HandshakeAndVerifyCertEdges(t *testing.T) {
	srvID, err := GenerateEphemeralIdentity("remote")
	if err != nil {
		t.Fatal(err)
	}
	cliID, err := GenerateEphemeralIdentity("host")
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := GenerateEphemeralIdentity("other")
	if err != nil {
		t.Fatal(err)
	}

	// Edge cases in VerifyPeerEd25519Cert.
	if _, _, err := VerifyPeerEd25519Cert(nil, nil); err == nil {
		t.Fatal("expected error for 0 peer certs")
	}
	if _, _, err := VerifyPeerEd25519Cert([][]byte{cliID.DER, srvID.DER}, nil); err == nil {
		t.Fatal("expected error for 2 peer certs")
	}
	if _, _, err := VerifyPeerEd25519Cert([][]byte{{}}, nil); err == nil {
		t.Fatal("expected error for empty DER")
	}
	if _, _, err := VerifyPeerEd25519Cert([][]byte{make([]byte, maxPeerCertDERBytes+1)}, nil); err == nil {
		t.Fatal("expected error for oversized DER")
	}
	if _, _, err := VerifyPeerEd25519Cert([][]byte{[]byte("not-der")}, nil); err == nil {
		t.Fatal("expected error for malformed DER")
	}
	if fp, _, err := VerifyPeerEd25519Cert([][]byte{cliID.DER}, &cliID.Fingerprint); err != nil || fp != cliID.Fingerprint {
		t.Fatalf("expected matching pin to pass: fp=%x err=%v", fp, err)
	}

	runHandshake := func(sCfg, cCfg *tls.Config) (error, error) {
		c1, c2 := net.Pipe()
		defer func() {
			// Closing an in-memory test pipe cannot fail in a meaningful way.
			_ = c1.Close()
		}()
		defer func() {
			// Closing an in-memory test pipe cannot fail in a meaningful way.
			_ = c2.Close()
		}()
		srvTLS := tls.Server(c1, sCfg)
		cliTLS := tls.Client(c2, cCfg)
		if err := srvTLS.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := cliTLS.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		sErrCh := make(chan error, 1)
		go func() { sErrCh <- srvTLS.Handshake() }()
		cErr := cliTLS.Handshake()
		if cErr != nil {
			// Unblock the server goroutine after client handshake failure.
			_ = c2.Close()
		}
		sErr := <-sErrCh
		return sErr, cErr
	}

	// Pinned mutual TLS 1.3 succeeds when both pins match.
	sErr, cErr := runHandshake(
		ServerTLSConfig(srvID, func() ([32]byte, bool) { return cliID.Fingerprint, true }),
		ClientTLSConfig(cliID, &srvID.Fingerprint),
	)
	if sErr != nil || cErr != nil {
		t.Fatalf("expected pinned TLS 1.3 handshake to succeed, got sErr=%v cErr=%v", sErr, cErr)
	}

	// Wrong client cert rejected by server pin.
	sErr, cErr = runHandshake(
		ServerTLSConfig(srvID, func() ([32]byte, bool) { return cliID.Fingerprint, true }),
		ClientTLSConfig(otherID, &srvID.Fingerprint),
	)
	if sErr == nil {
		t.Fatalf("expected server pin to reject unpinned client cert (cErr=%v)", cErr)
	}

	// Wrong server cert rejected by client pin.
	sErr, cErr = runHandshake(
		ServerTLSConfig(otherID, func() ([32]byte, bool) { return cliID.Fingerprint, true }),
		ClientTLSConfig(cliID, &srvID.Fingerprint),
	)
	if cErr == nil {
		t.Fatalf("expected client pin to reject unpinned server cert (sErr=%v)", sErr)
	}
}

func TestSanitizeMultilinePreviewAstralAndSASAlphabet(t *testing.T) {
	// SanitizeMultiline prefixes lines, truncates excess lines, and escapes controls.
	ml := SanitizeMultiline("line1\nline2\x1b[31m\nline3\nline4", "> ", 2, 100)
	if !strings.Contains(ml, "> line1\n> line2\\x1b[31m\n> ... (2 more line(s))") {
		t.Fatalf("unexpected SanitizeMultiline output: %q", ml)
	}
	capped := SanitizeMultiline("abcdefghij", "|", 10, 5)
	if capped != "|abcde\n|... (5 more byte(s) truncated)" {
		t.Fatalf("expected byte-capped SanitizeMultiline with truncation indicator, got %q", capped)
	}

	// FormatShellPreview quotes spaces, empty tokens, single quotes, and escapes controls.
	prev := FormatShellPreview("echo", []string{"hello world", "", "a'b", "ok", "\x1b"})
	wantPrev := `echo 'hello world' '' 'a'\''b' ok '\x1b'`
	if prev != wantPrev {
		t.Fatalf("FormatShellPreview = %q, want %q", prev, wantPrev)
	}

	// EscapeJSONControls encodes astral format rune U+E0001 as a UTF-16 surrogate pair.
	astral := []byte("{\"s\":\"a\U000E0001b\"}")
	esc := string(EscapeJSONControls(astral))
	if !strings.Contains(esc, `\udb40\udc01`) {
		t.Fatalf("expected UTF-16 surrogate escape for U+E0001, got %q", esc)
	}

	// formatSAS60 extracts bits 59..0 using Crockford Base32 without ambiguous chars.
	allOnes := []byte{0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	if got := formatSAS60(allOnes); got != "ZZZZ-ZZZZ-ZZZZ" {
		t.Fatalf("formatSAS60(bits 59..0 all 1) = %q, want ZZZZ-ZZZZ-ZZZZ", got)
	}
	topFourOnly := []byte{0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if got := formatSAS60(topFourOnly); got != "0000-0000-0000" {
		t.Fatalf("formatSAS60(bits 63..60 only) = %q, want 0000-0000-0000", got)
	}
	for i := 0; i < 64; i++ {
		var sample [8]byte
		binary.BigEndian.PutUint64(sample[:], uint64(0x123456789ABCDEF0)^uint64(i*0x0101010101010101))
		sas := formatSAS60(sample[:])
		if len(sas) != 14 || sas[4] != '-' || sas[9] != '-' {
			t.Fatalf("bad SAS shape: %q", sas)
		}
		for _, ch := range strings.ReplaceAll(sas, "-", "") {
			if !strings.ContainsRune(crockfordAlphabet, ch) || strings.ContainsRune("ILOU", ch) {
				t.Fatalf("SAS %q contains disallowed character %q", sas, ch)
			}
		}
	}
}

func TestDeniedResponseAndCryptoHelpers(t *testing.T) {
	resp := DeniedResponse("req-42", "blocked by policy")
	if resp.ReqID != "req-42" || resp.Status != StatusDenied || resp.ExitCode != DenyExitCode || resp.OperatorNote != "blocked by policy" {
		t.Fatalf("unexpected DeniedResponse: %+v", resp)
	}

	id1, err := RandomHex16()
	if err != nil {
		t.Fatalf("RandomHex16 failed: %v", err)
	}
	id2, err := RandomHex16()
	if err != nil {
		t.Fatalf("RandomHex16 second call failed: %v", err)
	}
	if len(id1) != 32 || len(id2) != 32 {
		t.Fatalf("expected 32 hex chars, got %d and %d", len(id1), len(id2))
	}
	if id1 != strings.ToLower(id1) {
		t.Fatalf("expected lowercase hex from RandomHex16, got %q", id1)
	}
	if _, err := hex.DecodeString(id1); err != nil {
		t.Fatalf("RandomHex16 returned invalid hex %q: %v", id1, err)
	}
	if id1 == id2 {
		t.Fatalf("expected distinct RandomHex16 values, got duplicate %q", id1)
	}

	var want32 [32]byte
	for i := range want32 {
		want32[i] = byte(i)
	}
	validHex := hex.EncodeToString(want32[:])
	decCases := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{"valid lowercase", validHex, false},
		{"valid uppercase with spaces", "  " + strings.ToUpper(validHex) + "\n", false},
		{"empty", "", true},
		{"short", validHex[:62], true},
		{"long", validHex + "00", true},
		{"non-hex", strings.Repeat("z", 64), true},
	}
	for _, tc := range decCases {
		got, err := DecodeHex32(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("DecodeHex32(%s) err=%v, wantErr=%v", tc.name, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != want32 {
			t.Errorf("DecodeHex32(%s) = %x, want %x", tc.name, got, want32)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestWriteFrameAndDecodeStrictBoundaries(t *testing.T) {
	var buf bytes.Buffer
	if _, err := WriteFrame(&buf, "", nil, PreAuthMaxFrameBytes); err == nil {
		t.Fatal("expected error for empty frame type")
	}
	if _, err := WriteFrame(&buf, FramePing, func() {}, PreAuthMaxFrameBytes); err == nil {
		t.Fatal("expected error for unmarshalable payload")
	}
	if _, err := WriteFrame(&buf, FramePing, map[string]string{"k": strings.Repeat("a", 64)}, 32); err == nil {
		t.Fatal("expected error when encoded frame exceeds maxBytes")
	}
	if _, err := WriteFrame(failingWriter{}, FramePing, nil, PreAuthMaxFrameBytes); err == nil {
		t.Fatal("expected write error to propagate from WriteFrame")
	}

	// WriteFrame with nil payload round-trips cleanly with empty payload.
	raw, err := WriteFrame(&buf, FramePing, nil, PreAuthMaxFrameBytes)
	if err != nil {
		t.Fatalf("WriteFrame(nil payload) failed: %v", err)
	}
	typ, payload, rawRecv, err := ReadFrame(&buf, PreAuthMaxFrameBytes)
	if err != nil {
		t.Fatalf("ReadFrame(nil payload) failed: %v", err)
	}
	if typ != FramePing || len(payload) != 0 || !bytes.Equal(raw, rawRecv) {
		t.Fatalf("unexpected nil-payload round-trip: typ=%q payload=%q", typ, string(payload))
	}

	strictCases := []struct {
		name    string
		raw     []byte
		wantErr bool
	}{
		{"valid", []byte(`{"conn_seq":7}`), false},
		{"empty", nil, true},
		{"unknown field", []byte(`{"conn_seq":7,"extra":1}`), true},
		{"trailing token", []byte(`{"conn_seq":7}{"conn_seq":8}`), true},
		{"malformed JSON", []byte(`{"conn_seq":`), true},
	}
	for _, tc := range strictCases {
		var dst ResumeOKPayload
		err := DecodeStrict(tc.raw, &dst)
		if (err != nil) != tc.wantErr {
			t.Errorf("DecodeStrict(%s) err=%v, wantErr=%v", tc.name, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && dst.ConnSeq != 7 {
			t.Errorf("DecodeStrict(%s) ConnSeq=%d, want 7", tc.name, dst.ConnSeq)
		}
	}
}

func TestSanitizeMultilineUTF8Boundaries(t *testing.T) {
	cases := []struct {
		name         string
		in           string
		prefix       string
		maxLines     int
		maxBytes     int
		want         string
		forbidSubstr string
	}{
		{
			name:         "2-byte rune split",
			in:           "a\u00e9bc",
			prefix:       "| ",
			maxLines:     10,
			maxBytes:     2,
			want:         "| a\n| ... (4 more byte(s) truncated)",
			forbidSubstr: `\xc3`,
		},
		{
			name:         "2-byte rune exact boundary",
			in:           "a\u00e9bc",
			prefix:       "| ",
			maxLines:     10,
			maxBytes:     3,
			want:         "| a\\u00e9\n| ... (2 more byte(s) truncated)",
			forbidSubstr: `\xc3`,
		},
		{
			name:         "3-byte CJK rune split",
			in:           "日本語",
			prefix:       "> ",
			maxLines:     10,
			maxBytes:     5,
			want:         "> \\u65e5\n> ... (6 more byte(s) truncated)",
			forbidSubstr: `\xe6`,
		},
		{
			name:         "4-byte emoji split inside rune",
			in:           "a\U0001f600b",
			prefix:       "",
			maxLines:     10,
			maxBytes:     4,
			want:         "a\n... (5 more byte(s) truncated)",
			forbidSubstr: `\xf0`,
		},
		{
			name:         "4-byte emoji exact boundary",
			in:           "a\U0001f600b",
			prefix:       "",
			maxLines:     10,
			maxBytes:     5,
			want:         "a\\U0001f600\n... (1 more byte(s) truncated)",
			forbidSubstr: `\xf0`,
		},
		{
			name:         "4-byte emoji at index zero",
			in:           "\U0001f600b",
			prefix:       "> ",
			maxLines:     10,
			maxBytes:     2,
			want:         "> \n> ... (5 more byte(s) truncated)",
			forbidSubstr: `\xf0`,
		},
		{
			name:     "invalid continuation bytes keep byte cap",
			in:       "\x80\x80\x80\x80\x80",
			prefix:   "",
			maxLines: 10,
			maxBytes: 4,
			want:     `\x80\x80\x80\x80` + "\n... (1 more byte(s) truncated)",
		},
	}
	for _, tc := range cases {
		got := SanitizeMultiline(tc.in, tc.prefix, tc.maxLines, tc.maxBytes)
		if got != tc.want {
			t.Errorf("SanitizeMultiline(%s) = %q, want %q", tc.name, got, tc.want)
		}
		if tc.forbidSubstr != "" && strings.Contains(got, tc.forbidSubstr) {
			t.Errorf("SanitizeMultiline(%s) emitted split UTF-8 byte %q in %q", tc.name, tc.forbidSubstr, got)
		}
	}
}

func TestRedactorConfigPatternsAndIdempotency(t *testing.T) {
	// Nil receiver is a safe no-op.
	var nilRed *Redactor
	if out, n := nilRed.RedactBytes([]byte("AKIAIOSFODNN7EXAMPLE")); string(out) != "AKIAIOSFODNN7EXAMPLE" || n != 0 {
		t.Fatalf("nil Redactor.RedactBytes changed input: out=%q n=%d", string(out), n)
	}
	if out, n := nilRed.RedactString("AKIAIOSFODNN7EXAMPLE"); out != "AKIAIOSFODNN7EXAMPLE" || n != 0 {
		t.Fatalf("nil Redactor.RedactString changed input: out=%q n=%d", out, n)
	}

	// enableBuiltin=false with nil extraPatterns produces a no-op disabled redactor.
	disabledRed, err := NewRedactor(false, nil)
	if err != nil {
		t.Fatalf("NewRedactor(false, nil) failed: %v", err)
	}
	if out, n := disabledRed.RedactString("AKIAIOSFODNN7EXAMPLE"); out != "AKIAIOSFODNN7EXAMPLE" || n != 0 {
		t.Fatalf("disabled redactor modified input: out=%q n=%d", out, n)
	}

	// enableBuiltin=false with valid extraPatterns compiles and applies only custom patterns.
	customOnly, err := NewRedactor(false, []string{`MYSECRET-[0-9]{4}`})
	if err != nil {
		t.Fatalf("NewRedactor(false, custom) failed: %v", err)
	}
	customOut, customCount := customOnly.RedactString("aws=AKIAIOSFODNN7EXAMPLE custom=MYSECRET-4242")
	if customCount != 1 || customOut != "aws=AKIAIOSFODNN7EXAMPLE custom=[REDACTED:CUSTOM]" {
		t.Fatalf("custom-only redactor got out=%q count=%d", customOut, customCount)
	}

	// Extra pattern caps and syntax checks run regardless of enableBuiltin.
	tooMany := make([]string, MaxExtraRedactPatterns+1)
	for i := range tooMany {
		tooMany[i] = "secret"
	}
	errCases := []struct {
		name          string
		enableBuiltin bool
		patterns      []string
	}{
		{"invalid regex disabled builtin", false, []string{"[unclosed"}},
		{"invalid regex enabled builtin", true, []string{"[unclosed"}},
		{"empty pattern disabled builtin", false, []string{""}},
		{"empty pattern enabled builtin", true, []string{""}},
		{"oversized pattern disabled builtin", false, []string{strings.Repeat("a", MaxRedactPatternBytes+1)}},
		{"oversized pattern enabled builtin", true, []string{strings.Repeat("a", MaxRedactPatternBytes+1)}},
		{"too many patterns disabled builtin", false, tooMany},
		{"too many patterns enabled builtin", true, tooMany},
	}
	for _, tc := range errCases {
		if _, err := NewRedactor(tc.enableBuiltin, tc.patterns); err == nil {
			t.Errorf("NewRedactor(%s) expected error, got nil", tc.name)
		}
	}

	// Single-count idempotent redaction for overlapping and extended built-in patterns.
	red, err := NewRedactor(true, nil)
	if err != nil {
		t.Fatalf("NewRedactor(true, nil) failed: %v", err)
	}
	cases := []struct {
		name      string
		in        string
		wantOut   string
		wantCount int
	}{
		{
			name:      "Authorization Bearer with GitHub token",
			in:        "Authorization: Bearer ghp_1234567890abcdefghijklmnopqrstuvwxyz",
			wantOut:   "Authorization: Bearer [REDACTED:TOKEN]",
			wantCount: 1,
		},
		{
			name:      "URL userinfo with GitHub token",
			in:        "https://u:ghp_1234567890abcdefghijklmnopqrstuvwxyz@host/repo",
			wantOut:   "https://u:[REDACTED:TOKEN]@host/repo",
			wantCount: 1,
		},
		{
			name:      "PGP private key complete",
			in:        "before\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBG...\n-----END PGP PRIVATE KEY BLOCK-----\nafter",
			wantOut:   "before\n[REDACTED:PRIVATE_KEY]\nafter",
			wantCount: 1,
		},
		{
			name:      "PGP private key truncated",
			in:        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGtruncated",
			wantOut:   "[REDACTED:PRIVATE_KEY]",
			wantCount: 1,
		},
		{
			name:      "GitHub OAuth gho token",
			in:        "tok=gho_1234567890abcdefghijklmnopqrstuvwxyz",
			wantOut:   "tok=[REDACTED:TOKEN]",
			wantCount: 1,
		},
		{
			name:      "GitHub user ghu token",
			in:        "tok=ghu_1234567890abcdefghijklmnopqrstuvwxyz",
			wantOut:   "tok=[REDACTED:TOKEN]",
			wantCount: 1,
		},
		{
			name:      "GitHub server ghs token",
			in:        "tok=ghs_1234567890abcdefghijklmnopqrstuvwxyz",
			wantOut:   "tok=[REDACTED:TOKEN]",
			wantCount: 1,
		},
		{
			name:      "GitHub refresh ghr token",
			in:        "tok=ghr_1234567890abcdefghijklmnopqrstuvwxyz",
			wantOut:   "tok=[REDACTED:TOKEN]",
			wantCount: 1,
		},
		{
			name:      "double-quoted password with spaces",
			in:        `password="my secret"`,
			wantOut:   `password="[REDACTED:SECRET]"`,
			wantCount: 1,
		},
		{
			name:      "single-quoted password with spaces",
			in:        `password='my secret'`,
			wantOut:   `password='[REDACTED:SECRET]'`,
			wantCount: 1,
		},
		{
			name:      "JSON quoted password with spaces",
			in:        `{"password": "my db secret", "user": "alice"}`,
			wantOut:   `{"password": "[REDACTED:SECRET]", "user": "alice"}`,
			wantCount: 1,
		},
		{
			name:      "JSON quoted token does not double-redact",
			in:        `{"password": "ghp_1234567890abcdefghijklmnopqrstuvwxyz"}`,
			wantOut:   `{"password": "[REDACTED:TOKEN]"}`,
			wantCount: 1,
		},
		{
			name:      "Cookie header idempotent",
			in:        "Cookie: session_id=abc123def456",
			wantOut:   "Cookie: [REDACTED:COOKIE]",
			wantCount: 1,
		},
	}
	for _, tc := range cases {
		got, count := red.RedactString(tc.in)
		if got != tc.wantOut || count != tc.wantCount {
			t.Errorf("RedactString(%s) = (%q, %d), want (%q, %d)", tc.name, got, count, tc.wantOut, tc.wantCount)
			continue
		}
		// Second pass must be strictly idempotent with zero additional matches.
		got2, count2 := red.RedactString(got)
		if got2 != got || count2 != 0 {
			t.Errorf("RedactString(%s) not idempotent on second pass: (%q, %d)", tc.name, got2, count2)
		}
	}
}
