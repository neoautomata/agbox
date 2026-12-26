package vcsfuse

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"agbox/internal/config"
	"github.com/hanwen/go-fuse/v2/fuse"
)

func TestFilteredNodeSensitiveFileMasking(t *testing.T) {
	slot := &shareSlot{
		hidden: buildHiddenSet(nil),
	}
	slot.setVCSPolicy(config.VCSAllow)

	node := &filteredNode{
		slot:   slot,
		hidden: slot.hidden,
	}
	dir := &filteredDir{
		slot:   slot,
		hidden: slot.hidden,
	}

	// Even when VCS is exposed (VCSAllow), sensitive project files stay masked by default.
	for _, secret := range []string{".env", ".env.local", "server.pem", "private.key", "terraform.tfstate"} {
		if !node.isHidden(secret) {
			t.Errorf("node.isHidden(%q) = false, want true when ExposeSecrets is false", secret)
		}
		if !dir.isEntryHidden(secret) {
			t.Errorf("dir.isEntryHidden(%q) = false, want true when ExposeSecrets is false", secret)
		}
	}
	// Safe template and normal files remain visible.
	for _, okName := range []string{".env.example", "README.md", "main.go"} {
		if node.isHidden(okName) {
			t.Errorf("node.isHidden(%q) = true, want false", okName)
		}
		if dir.isEntryHidden(okName) {
			t.Errorf("dir.isEntryHidden(%q) = true, want false", okName)
		}
	}

	// Enabling ExposeSecrets exposes sensitive project files.
	slot.setExposeSecrets(true)
	for _, secret := range []string{".env", "private.key", "terraform.tfstate"} {
		if node.isHidden(secret) {
			t.Errorf("node.isHidden(%q) = true, want false when ExposeSecrets is true", secret)
		}
		if dir.isEntryHidden(secret) {
			t.Errorf("dir.isEntryHidden(%q) = true, want false when ExposeSecrets is true", secret)
		}
	}
}

func TestFilteredNodeSensitiveFileLookupAndReaddir(t *testing.T) {
	srcDir := t.TempDir()
	for _, name := range []string{".env", ".env.example", "private.key", "README.md"} {
		if err := os.WriteFile(filepath.Join(srcDir, name), []byte("data\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pr, _, err := newPinnedRoot(srcDir)
	if err != nil {
		t.Fatalf("newPinnedRoot: %v", err)
	}
	defer pr.Close()

	hidden := buildHiddenSet(nil)
	slot := newShareSlotWithIDMap(1, "proj", srcDir, false, "", pr, hidden, false, config.VCSAllow, guestIDMap{})
	root := &filteredNode{
		root:   pr,
		slot:   slot,
		hidden: hidden,
		isRoot: true,
	}
	root.rootNode = root

	// Readdir must omit .env and private.key while keeping .env.example and README.md.
	stream, errno := root.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("Readdir failed: %v", errno)
	}
	seen := make(map[string]bool)
	for stream.HasNext() {
		de, e := stream.Next()
		if e != 0 {
			t.Fatalf("Readdir Next: %v", e)
		}
		seen[de.Name] = true
	}
	stream.Close()
	if seen[".env"] || seen["private.key"] {
		t.Fatalf("sensitive files leaked in Readdir: %v", seen)
	}
	if !seen[".env.example"] || !seen["README.md"] {
		t.Fatalf("expected safe files missing in Readdir: %v", seen)
	}

	// Lookup on masked sensitive files must return ENOENT.
	var out fuse.EntryOut
	if _, errno := root.Lookup(context.Background(), ".env", &out); errno != syscall.ENOENT {
		t.Fatalf("Lookup(.env) = %v, want ENOENT", errno)
	}
	if _, errno := root.Lookup(context.Background(), "private.key", &out); errno != syscall.ENOENT {
		t.Fatalf("Lookup(private.key) = %v, want ENOENT", errno)
	}

	// Create on masked sensitive file must return EPERM.
	if _, _, _, errno := root.Create(context.Background(), ".env", syscall.O_WRONLY|syscall.O_CREAT, 0o600, &out); errno != syscall.EPERM {
		t.Fatalf("Create(.env) = %v, want EPERM", errno)
	}

	// After exposing secrets, Readdir includes .env and private.key.
	slot.setExposeSecrets(true)
	stream2, errno := root.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("Readdir exposed failed: %v", errno)
	}
	seen2 := make(map[string]bool)
	for stream2.HasNext() {
		de, e := stream2.Next()
		if e != 0 {
			t.Fatalf("Readdir Next exposed: %v", e)
		}
		seen2[de.Name] = true
	}
	stream2.Close()
	if !seen2[".env"] || !seen2["private.key"] {
		t.Fatalf("expected sensitive files visible when ExposeSecrets=true: %v", seen2)
	}
}
