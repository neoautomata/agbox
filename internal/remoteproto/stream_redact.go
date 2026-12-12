package remoteproto

import (
	"bytes"
	"strings"
)

const (
	// streamRedactTailHoldback keeps trailing bytes across chunk boundaries on long lines.
	streamRedactTailHoldback = 256

	// streamRedactLineCap bounds line buffering before emitting with tail holdback.
	streamRedactLineCap = 16 * 1024
)

var pemBeginMarkers = [][]byte{
	[]byte("-----BEGIN "),
}

var pemEndMarkers = [][]byte{
	[]byte("-----END "),
}

var partialSecretPrefixes = []string{
	"-----BEGIN",
	"AKIA",
	"ASIA",
	"ghp_",
	"gho_",
	"ghu_",
	"ghs_",
	"ghr_",
	"github_pat_",
	"glpat-",
	"xoxb-",
	"xoxa-",
	"xoxp-",
	"xoxr-",
	"xoxs-",
	"sk-ant-",
	"sk-",
	"AIza",
	"eyJ",
	"Authorization:",
	"Cookie:",
	"Set-Cookie:",
	"password",
	"passwd",
	"secret",
	"api_key",
	"api-key",
	"access_token",
	"auth_token",
	"private_key",
	"client_secret",
}

// StreamRedactor applies best-effort incremental redaction across streaming chunks.
// It buffers complete lines, holds back a trailing overlap window on long lines,
// suppresses partial-secret flushes, and suppresses multiline PEM private key blocks.
type StreamRedactor struct {
	redactor      *Redactor
	buf           []byte
	inPEMBlock    bool
	pemRedacted   bool
	redactedCount int
}

// NewStreamRedactor wraps redactor for incremental stream processing.
func NewStreamRedactor(redactor *Redactor) *StreamRedactor {
	return &StreamRedactor{redactor: redactor}
}

// Write ingests one streaming chunk and returns safe bytes ready for immediate forwarding.
func (s *StreamRedactor) Write(chunk []byte) []byte {
	if len(chunk) == 0 {
		return nil
	}
	if s.redactor == nil || !s.redactor.enabled {
		out := make([]byte, len(chunk))
		copy(out, chunk)
		return out
	}
	s.buf = append(s.buf, chunk...)
	return s.drain(false)
}

// FlushIdle flushes buffered partial-line bytes after an idle interval unless
// the buffer is inside a PEM private key block or ends with a partial secret prefix.
func (s *StreamRedactor) FlushIdle() []byte {
	if s.redactor == nil || !s.redactor.enabled || len(s.buf) == 0 {
		return nil
	}
	if s.inPEMBlock {
		return nil
	}
	if endsWithPartialSecretPrefix(s.buf) {
		return nil
	}
	redacted, cnt := s.redactor.RedactBytes(s.buf)
	s.redactedCount += cnt
	s.buf = s.buf[:0]
	out := make([]byte, len(redacted))
	copy(out, redacted)
	return out
}

// Close flushes all remaining buffered bytes at stream EOF.
func (s *StreamRedactor) Close() []byte {
	if s.redactor == nil || !s.redactor.enabled {
		return nil
	}
	return s.drain(true)
}

// RedactedCount returns the cumulative count of redaction matches applied so far.
func (s *StreamRedactor) RedactedCount() int {
	return s.redactedCount
}

func (s *StreamRedactor) drain(eof bool) []byte {
	var out bytes.Buffer
	for len(s.buf) > 0 {
		if s.inPEMBlock {
			endIdx := indexPEMEndLine(s.buf)
			if endIdx >= 0 {
				if !s.pemRedacted {
					out.WriteString("[REDACTED:PRIVATE_KEY]\n")
					s.pemRedacted = true
					s.redactedCount++
				}
				s.buf = s.buf[endIdx:]
				s.inPEMBlock = false
				s.pemRedacted = false
				continue
			}
			if eof {
				if !s.pemRedacted {
					out.WriteString("[REDACTED:PRIVATE_KEY]")
					s.pemRedacted = true
					s.redactedCount++
				}
				s.buf = s.buf[:0]
				s.inPEMBlock = false
				s.pemRedacted = false
				break
			}
			// Keep only a small tail while discarding PEM body bytes so memory stays bounded.
			if len(s.buf) > streamRedactTailHoldback {
				if !s.pemRedacted {
					out.WriteString("[REDACTED:PRIVATE_KEY]")
					s.pemRedacted = true
					s.redactedCount++
				}
				keep := s.buf[len(s.buf)-streamRedactTailHoldback:]
				s.buf = append(s.buf[:0], keep...)
			}
			break
		}

		// Detect PEM private key header start.
		if idx := indexPEMPrivateKeyBegin(s.buf); idx >= 0 {
			if idx > 0 {
				prefix := s.buf[:idx]
				red, cnt := s.redactor.RedactBytes(prefix)
				s.redactedCount += cnt
				out.Write(red)
			}
			s.buf = s.buf[idx:]
			s.inPEMBlock = true
			s.pemRedacted = false
			continue
		}

		if nl := bytes.IndexByte(s.buf, '\n'); nl >= 0 {
			line := s.buf[:nl+1]
			red, cnt := s.redactor.RedactBytes(line)
			s.redactedCount += cnt
			out.Write(red)
			s.buf = s.buf[nl+1:]
			continue
		}

		if eof {
			red, cnt := s.redactor.RedactBytes(s.buf)
			s.redactedCount += cnt
			out.Write(red)
			s.buf = s.buf[:0]
			break
		}

		// Long line without newline: flush prefix while keeping a tail overlap holdback.
		if len(s.buf) > streamRedactLineCap+streamRedactTailHoldback {
			cut := len(s.buf) - streamRedactTailHoldback
			prefix := s.buf[:cut]
			red, cnt := s.redactor.RedactBytes(prefix)
			s.redactedCount += cnt
			out.Write(red)
			keep := s.buf[cut:]
			s.buf = append(s.buf[:0], keep...)
		}
		break
	}
	if out.Len() == 0 {
		return nil
	}
	return out.Bytes()
}

func indexPEMPrivateKeyBegin(b []byte) int {
	for _, marker := range pemBeginMarkers {
		offset := 0
		for {
			idx := bytes.Index(b[offset:], marker)
			if idx < 0 {
				break
			}
			pos := offset + idx
			lineEnd := bytes.IndexByte(b[pos:], '\n')
			var header []byte
			if lineEnd >= 0 {
				header = b[pos : pos+lineEnd]
			} else {
				header = b[pos:]
			}
			if bytes.Contains(header, []byte("PRIVATE KEY")) {
				return pos
			}
			offset = pos + len(marker)
		}
	}
	return -1
}

func indexPEMEndLine(b []byte) int {
	for _, marker := range pemEndMarkers {
		offset := 0
		for {
			idx := bytes.Index(b[offset:], marker)
			if idx < 0 {
				break
			}
			pos := offset + idx
			lineEnd := bytes.IndexByte(b[pos:], '\n')
			if lineEnd < 0 {
				// Wait for the closing dashes or newline.
				tail := b[pos:]
				if bytes.Contains(tail, []byte("PRIVATE KEY")) && bytes.HasSuffix(bytes.TrimRight(tail, "\r"), []byte("-----")) {
					return len(b)
				}
				return -1
			}
			line := b[pos : pos+lineEnd]
			if bytes.Contains(line, []byte("PRIVATE KEY")) {
				return pos + lineEnd + 1
			}
			offset = pos + len(marker)
		}
	}
	return -1
}

func endsWithPartialSecretPrefix(b []byte) bool {
	tail := b
	if len(tail) > 64 {
		tail = tail[len(tail)-64:]
	}
	low := strings.ToLower(string(tail))
	for _, pfx := range partialSecretPrefixes {
		lp := strings.ToLower(pfx)
		if strings.Contains(low, lp) {
			return true
		}
		// Check trailing partial match of prefix (at least 2 chars).
		maxLen := len(lp) - 1
		if maxLen > len(low) {
			maxLen = len(low)
		}
		for n := maxLen; n >= 2; n-- {
			if strings.HasSuffix(low, lp[:n]) {
				return true
			}
		}
	}
	return false
}
