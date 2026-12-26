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

func TestSlotToStatusPreservesExposeSecrets(t *testing.T) {
	slot := &shareSlot{
		guestName: "proj",
		hostPath:  "/home/alice/proj",
		hidden:    buildHiddenSet(nil),
	}
	slot.setVCSPolicy(config.VCSAllow)

	stFalse := slotToStatus(slot)
	if stFalse.ExposeSecrets {
		t.Fatalf("slotToStatus(default).ExposeSecrets = true, want false")
	}

	slot.setExposeSecrets(true)
	stTrue := slotToStatus(slot)
	if !stTrue.ExposeSecrets {
		t.Fatalf("slotToStatus(exposed).ExposeSecrets = false, want true")
	}
}

func TestFilteredNodeSymlinkReadlinkRenameAndRelPathSensitiveMask(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	for _, name := range []string{".env", "private.key", "README.md"} {
		if err := os.WriteFile(filepath.Join(srcDir, name), []byte("data\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Pre-create symlinks on disk to test Readlink and Rename enforcement.
	if err := os.Symlink(".env", filepath.Join(srcDir, "pre-env-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../private.key", filepath.Join(srcDir, "sub", "pre-key-link")); err != nil {
		t.Fatal(err)
	}

	pr, _, err := newPinnedRoot(srcDir)
	if err != nil {
		t.Fatalf("newPinnedRoot: %v", err)
	}
	t.Cleanup(pr.Close)

	hidden := buildHiddenSet(defaultHiddenEntries())
	slot := newShareSlotWithIDMap(1, "proj", srcDir, false, "", pr, hidden, false, config.VCSAllow, guestIDMap{})
	root := &filteredNode{
		root:   pr,
		slot:   slot,
		hidden: hidden,
		isRoot: true,
	}
	root.rootNode = root
	initTestNodeFS(root)

	var out fuse.EntryOut

	// Symlink rejects targets that point to masked sensitive files.
	if _, errno := root.Symlink(ctx, ".env", "link-env", &out); errno != syscall.EPERM {
		t.Fatalf("Symlink(.env) = %v, want EPERM", errno)
	}
	if _, errno := root.Symlink(ctx, "private.key", "link-key", &out); errno != syscall.EPERM {
		t.Fatalf("Symlink(private.key) = %v, want EPERM", errno)
	}

	// Readlink rejects existing symlinks that point to masked sensitive files.
	preEnvIno, errno := root.Lookup(ctx, "pre-env-link", &out)
	if errno != 0 {
		t.Fatalf("Lookup(pre-env-link): %v", errno)
	}
	root.AddChild("pre-env-link", preEnvIno, true)
	preEnvNode := preEnvIno.Operations().(*filteredNode)
	if _, errno := preEnvNode.Readlink(ctx); errno != syscall.EPERM {
		t.Fatalf("Readlink(pre-env-link) = %v, want EPERM", errno)
	}

	// Rename rejects moving a symlink or directory containing a symlink to a masked sensitive file.
	if errno := root.Rename(ctx, "pre-env-link", root, "moved-env-link", 0); errno != syscall.EPERM {
		t.Fatalf("Rename(pre-env-link) = %v, want EPERM", errno)
	}
	if errno := root.Rename(ctx, "sub", root, "sub-moved", 0); errno != syscall.EPERM {
		t.Fatalf("Rename(sub with ../private.key symlink) = %v, want EPERM", errno)
	}

	// Expose secrets and verify Symlink, Readlink, and Rename succeed.
	slot.setExposeSecrets(true)
	linkEnvIno, errno := root.Symlink(ctx, ".env", "link-env", &out)
	if errno != 0 {
		t.Fatalf("Symlink(.env) with ExposeSecrets=true failed: %v", errno)
	}
	root.AddChild("link-env", linkEnvIno, true)
	if target, errno := linkEnvIno.Operations().(*filteredNode).Readlink(ctx); errno != 0 || string(target) != ".env" {
		t.Fatalf("Readlink(link-env) = (%q, %v), want (.env, 0)", string(target), errno)
	}

	linkKeyIno, errno := root.Symlink(ctx, "private.key", "link-key", &out)
	if errno != 0 {
		t.Fatalf("Symlink(private.key) with ExposeSecrets=true failed: %v", errno)
	}
	root.AddChild("link-key", linkKeyIno, true)
	if target, errno := linkKeyIno.Operations().(*filteredNode).Readlink(ctx); errno != 0 || string(target) != "private.key" {
		t.Fatalf("Readlink(link-key) = (%q, %v), want (private.key, 0)", string(target), errno)
	}

	if target, errno := preEnvNode.Readlink(ctx); errno != 0 || string(target) != ".env" {
		t.Fatalf("Readlink(pre-env-link) with ExposeSecrets=true = (%q, %v), want (.env, 0)", string(target), errno)
	}
	if errno := root.Rename(ctx, "sub", root, "sub-moved", 0); errno != 0 {
		t.Fatalf("Rename(sub) with ExposeSecrets=true failed: %v", errno)
	}

	// Lookup .env while exposed, then hide secrets and verify validatedRelPath returns ENOENT.
	envIno, errno := root.Lookup(ctx, ".env", &out)
	if errno != 0 {
		t.Fatalf("Lookup(.env) with ExposeSecrets=true: %v", errno)
	}
	root.AddChild(".env", envIno, true)
	envNode := envIno.Operations().(*filteredNode)
	if rel, errno := envNode.validatedRelPath(); errno != 0 || rel != ".env" {
		t.Fatalf("validatedRelPath(.env) exposed = (%q, %v), want (.env, 0)", rel, errno)
	}
	slot.setExposeSecrets(false)
	if _, errno := envNode.validatedRelPath(); errno != syscall.ENOENT {
		t.Fatalf("validatedRelPath(.env) masked = %v, want ENOENT", errno)
	}
}

func TestFilteredDirLookup(t *testing.T) {
	ctx := context.Background()
	srcDir := t.TempDir()
	for _, name := range []string{"README.md", ".env", ".gitignore"} {
		if err := os.WriteFile(filepath.Join(srcDir, name), []byte("data\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	pr, _, err := newPinnedRoot(srcDir)
	if err != nil {
		t.Fatalf("newPinnedRoot: %v", err)
	}
	t.Cleanup(pr.Close)

	hidden := buildHiddenSet(defaultHiddenEntries())
	slot := newShareSlotWithIDMap(1, "proj", srcDir, false, "", pr, hidden, false, config.VCSMask, guestIDMap{})
	root := &filteredNode{
		root:   pr,
		slot:   slot,
		hidden: hidden,
		isRoot: true,
	}
	root.rootNode = root
	initTestNodeFS(root)

	fh, _, errno := root.OpendirHandle(ctx, 0)
	if errno != 0 {
		t.Fatalf("OpendirHandle: %v", errno)
	}
	dir := fh.(*filteredDir)
	t.Cleanup(func() {
		dir.Releasedir(ctx, 0)
	})

	var out fuse.EntryOut

	// Invalid component returns EINVAL.
	if _, errno := dir.Lookup(ctx, "a/b", &out); errno != syscall.EINVAL {
		t.Fatalf("Lookup(invalid) = %v, want EINVAL", errno)
	}

	// Visible file returns a valid child inode and hits the child cache on repeat lookup.
	ino1, errno := dir.Lookup(ctx, "README.md", &out)
	if errno != 0 || ino1 == nil {
		t.Fatalf("Lookup(README.md) = (%v, %v), want non-nil inode and 0", ino1, errno)
	}
	root.AddChild("README.md", ino1, true)
	ino2, errno := dir.Lookup(ctx, "README.md", &out)
	if errno != 0 || ino2 != ino1 {
		t.Fatalf("cached Lookup(README.md) = (%v, %v), want cached inode %v", ino2, errno, ino1)
	}

	// Masked VCS entry and masked sensitive file return ENOENT.
	if _, errno := dir.Lookup(ctx, ".gitignore", &out); errno != syscall.ENOENT {
		t.Fatalf("Lookup(.gitignore) = %v, want ENOENT", errno)
	}
	if _, errno := dir.Lookup(ctx, ".env", &out); errno != syscall.ENOENT {
		t.Fatalf("Lookup(.env) = %v, want ENOENT", errno)
	}
	if _, errno := dir.Lookup(ctx, "missing.txt", &out); errno != syscall.ENOENT {
		t.Fatalf("Lookup(missing.txt) = %v, want ENOENT", errno)
	}

	// Exposing secrets makes .env visible through filteredDir.Lookup.
	slot.setExposeSecrets(true)
	envIno, errno := dir.Lookup(ctx, ".env", &out)
	if errno != 0 || envIno == nil {
		t.Fatalf("Lookup(.env) exposed = (%v, %v), want non-nil inode and 0", envIno, errno)
	}

	// Revoking the directory handle returns its revocation errno.
	dir.revoke(syscall.ESTALE)
	if _, errno := dir.Lookup(ctx, "README.md", &out); errno != syscall.ESTALE {
		t.Fatalf("Lookup(after revoke) = %v, want ESTALE", errno)
	}

	// Opening a second handle and revoking the slot returns ESTALE.
	fh2, _, errno := root.OpendirHandle(ctx, 0)
	if errno != 0 {
		t.Fatalf("OpendirHandle(2): %v", errno)
	}
	dir2 := fh2.(*filteredDir)
	t.Cleanup(func() {
		dir2.Releasedir(ctx, 0)
	})
	slot.revoked.Store(true)
	if _, errno := dir2.Lookup(ctx, "README.md", &out); errno != syscall.ESTALE {
		t.Fatalf("Lookup(after slot revoke) = %v, want ESTALE", errno)
	}
}
