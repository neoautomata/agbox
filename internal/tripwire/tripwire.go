// Package tripwire manages decoy credential tokens and scans byte streams
// with a linear-time Aho-Corasick automaton to detect exfiltration attempts.
//
// Security properties:
//   - Decoy files use realistic paths and formats without trap keywords.
//   - SaveTokensFile writes host token files at mode 0600 in a private directory.
//   - LoadTokensFile opens host token files with O_NOFOLLOW and O_NONBLOCK.
//   - Matcher scans byte slices in linear time without regex backtracking.
package tripwire

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"agbox/internal/config"
)

const (
	// TokensFileName is the host-side filename inside DATA_DIR storing active tripwire tokens.
	TokensFileName = "tripwire.tokens"

	maxTokensFileBytes = 256 * 1024
)

// ValidateToken verifies that a tripwire token has safe length and printable ASCII characters.
func ValidateToken(token string) error {
	if len(token) < 8 || len(token) > 256 {
		return errors.New("tripwire token must be 8 to 256 characters")
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c <= 0x20 || c >= 0x7F {
			return errors.New("tripwire token must contain only printable non-whitespace ASCII")
		}
		switch c {
		case '"', '\\', '/', '<', '>', '&', '\'':
			return fmt.Errorf("tripwire token cannot contain %q", c)
		}
	}
	return nil
}

// GenerateDecoyAWSPair generates a realistic-looking decoy AWS access key ID and secret key.
// Neither value contains trap or canary wording.
func GenerateDecoyAWSPair() (accessKeyID, secretAccessKey string, err error) {
	var rawID [10]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return "", "", fmt.Errorf("generate decoy key id: %w", err)
	}
	encID := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawID[:])
	accessKeyID = "AKIA" + strings.ToUpper(encID[:16])

	var rawSec [24]byte
	if _, err := rand.Read(rawSec[:]); err != nil {
		return "", "", fmt.Errorf("generate decoy secret key: %w", err)
	}
	// Use URL-safe base64 without slash so the token passes ValidateToken cleanly.
	secretAccessKey = base64.RawURLEncoding.EncodeToString(rawSec[:])
	return accessKeyID, secretAccessKey, nil
}

// FormatDecoyAWSCredentials builds a realistic ~/.aws/credentials file payload.
func FormatDecoyAWSCredentials(accessKeyID, secretAccessKey string) string {
	return fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = us-east-1\n", accessKeyID, secretAccessKey)
}

// BuildGuestDecoySetupScript returns a guest shell snippet that plants a subtle
// decoy ~/.aws/credentials file if the file does not already exist.
// It returns an empty string if either token fails validation.
func BuildGuestDecoySetupScript(accessKeyID, secretAccessKey string) string {
	if ValidateToken(accessKeyID) != nil || ValidateToken(secretAccessKey) != nil {
		return ""
	}
	payload := FormatDecoyAWSCredentials(accessKeyID, secretAccessKey)
	return fmt.Sprintf(`set -eu
if [ ! -L /home/agent ] && [ ! -L /home/agent/.aws ] && [ ! -L /home/agent/.aws/credentials ] && [ ! -e /home/agent/.aws/credentials ]; then
  mkdir -p /home/agent/.aws
  chmod 0700 /home/agent/.aws
  cat <<'AGBOX_AWS_EOF' > /home/agent/.aws/credentials
%sAGBOX_AWS_EOF
  chmod 0600 /home/agent/.aws/credentials
  chown 1000:1000 /home/agent/.aws /home/agent/.aws/credentials
fi
`, payload)
}

// acNode is one state in the Aho-Corasick trie.
type acNode struct {
	next   map[byte]int
	fail   int
	output int // index into Matcher.tokens, or -1
}

// Matcher performs linear-time multi-pattern substring scanning for tripwire tokens.
type Matcher struct {
	tokens []string
	nodes  []acNode
}

// NewMatcher compiles a set of valid tripwire tokens into an Aho-Corasick automaton.
func NewMatcher(tokens []string) *Matcher {
	seen := make(map[string]bool, len(tokens))
	valid := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" || seen[tok] || ValidateToken(tok) != nil {
			continue
		}
		seen[tok] = true
		valid = append(valid, tok)
	}
	if len(valid) == 0 {
		return &Matcher{}
	}

	nodes := []acNode{{next: make(map[byte]int), output: -1}}
	for idx, tok := range valid {
		cur := 0
		for i := 0; i < len(tok); i++ {
			b := tok[i]
			nxt, ok := nodes[cur].next[b]
			if !ok {
				nxt = len(nodes)
				nodes[cur].next[b] = nxt
				nodes = append(nodes, acNode{next: make(map[byte]int), output: -1})
			}
			cur = nxt
		}
		nodes[cur].output = idx
	}

	// Build failure links via BFS.
	queue := make([]int, 0, len(nodes))
	for _, nxt := range nodes[0].next {
		nodes[nxt].fail = 0
		queue = append(queue, nxt)
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for b, v := range nodes[u].next {
			f := nodes[u].fail
			for f != 0 {
				if _, ok := nodes[f].next[b]; ok {
					break
				}
				f = nodes[f].fail
			}
			if target, ok := nodes[f].next[b]; ok {
				nodes[v].fail = target
			} else {
				nodes[v].fail = 0
			}
			if nodes[v].output < 0 {
				nodes[v].output = nodes[nodes[v].fail].output
			}
			queue = append(queue, v)
		}
	}

	return &Matcher{tokens: valid, nodes: nodes}
}

// Count returns the number of compiled tokens.
func (m *Matcher) Count() int {
	if m == nil {
		return 0
	}
	return len(m.tokens)
}

// FindBytes scans data and returns the first matched token, or empty string if clean.
func (m *Matcher) FindBytes(data []byte) (string, bool) {
	if m == nil || len(m.tokens) == 0 || len(data) == 0 {
		return "", false
	}
	state := 0
	for _, b := range data {
		for state != 0 {
			if _, ok := m.nodes[state].next[b]; ok {
				break
			}
			state = m.nodes[state].fail
		}
		if nxt, ok := m.nodes[state].next[b]; ok {
			state = nxt
		}
		if out := m.nodes[state].output; out >= 0 {
			return m.tokens[out], true
		}
	}
	return "", false
}

// FindString scans s and returns the first matched token, or empty string if clean.
func (m *Matcher) FindString(s string) (string, bool) {
	if m == nil || len(m.tokens) == 0 || len(s) == 0 {
		return "", false
	}
	return m.FindBytes([]byte(s))
}

// TokensPath returns the host tripwire tokens file path under dataDir.
func TokensPath(dataDir string) string {
	return filepath.Join(dataDir, TokensFileName)
}

// LoadTokensFile reads valid tokens from a host tokens file opened with O_NOFOLLOW.
// Missing files return nil, nil.
func LoadTokensFile(path string) ([]string, error) {
	f, err := os.OpenFile(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open tripwire tokens %s: %w", path, err)
	}
	defer func() {
		// Close errors on a read-only descriptor do not affect read data.
		_ = f.Close()
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat tripwire tokens %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("tripwire tokens %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("tripwire tokens %s permissions %04o are too wide (want 0600)", path, info.Mode().Perm())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("stat tripwire tokens %s: missing syscall stat", path)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("tripwire tokens %s owner UID %d does not match current user", path, st.Uid)
	}
	if info.Size() > maxTokensFileBytes {
		return nil, fmt.Errorf("tripwire tokens %s exceeds %d bytes", path, maxTokensFileBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTokensFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read tripwire tokens %s: %w", path, err)
	}
	if len(raw) > maxTokensFileBytes {
		return nil, fmt.Errorf("tripwire tokens %s exceeds %d bytes", path, maxTokensFileBytes)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if ValidateToken(line) == nil {
			out = append(out, line)
		}
	}
	return out, nil
}

// SaveTokensFile writes tokens atomically at mode 0600 inside a private directory.
func SaveTokensFile(path string, tokens []string) error {
	dir := filepath.Dir(path)
	if err := config.EnsurePrivateDir(dir); err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("# agbox tripwire tokens (mode 0600)\n")
	for _, tok := range tokens {
		if err := ValidateToken(tok); err != nil {
			return err
		}
		sb.WriteString(tok)
		sb.WriteByte('\n')
	}
	tmp, err := os.CreateTemp(dir, ".tripwire-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			// Best-effort removal of temporary file on error path.
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		// Defer removes the temporary file. Return the primary chmod error.
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(sb.String()); err != nil {
		// Defer removes the temporary file. Return the primary write error.
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		// Defer removes the temporary file. Return the primary sync error.
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	dirFile, err := os.OpenFile(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	syncErr := dirFile.Sync()
	closeErr := dirFile.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// EnsureHostDecoyTokens loads existing tokens or creates a fresh decoy AWS pair in dataDir.
func EnsureHostDecoyTokens(dataDir string) ([]string, error) {
	path := TokensPath(dataDir)
	existing, err := LoadTokensFile(path)
	if err != nil {
		return nil, err
	}
	if len(existing) >= 2 {
		return existing, nil
	}
	id, sec, err := GenerateDecoyAWSPair()
	if err != nil {
		return nil, err
	}
	tokens := append([]string{id, sec}, existing...)
	if err := SaveTokensFile(path, tokens); err != nil {
		return nil, err
	}
	return tokens, nil
}
