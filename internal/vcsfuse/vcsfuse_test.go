package vcsfuse

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"agbox/internal/config"
	"agbox/internal/mounttab"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"
)

func TestIsProtectedXattr(t *testing.T) {
	tests := []struct {
		attr string
		want bool
	}{
		{"security.capability", true},
		{"security.selinux", true},
		{"system.posix_acl_access", true},
		{"system.posix_acl_default", true},
		{"trusted.overlay.opaque", true},
		{"user.", true},
		{"", true},
		{"user.comment", false},
		{"user.agbox.tag", false},
	}

	for _, tc := range tests {
		if got := isProtectedXattr(tc.attr); got != tc.want {
			t.Errorf("isProtectedXattr(%q) = %v, want %v", tc.attr, got, tc.want)
		}
	}
}

func TestValidateSymlinkTarget(t *testing.T) {
	hidden := buildHiddenSet(defaultHiddenEntries())
	cases := []struct {
		parent string
		name   string
		target string
		want   syscall.Errno
	}{
		{"", "link.go", "main.go", 0},
		{"", "link_sub", "pkg/lib.go", 0},
		{"pkg", "up_ok", "../main.go", 0},
		{"pkg/deep", "up2_ok", "../../main.go", 0},
		{"", "github_ok", ".github/workflows/ci.yml", 0},
		{"", "abs_bad", "/etc/passwd", syscall.EPERM},
		{"", "escape_root", "../secret.txt", syscall.EPERM},
		{"pkg", "escape_sub", "../../secret.txt", syscall.EPERM},
		{"", "git_target", ".git/config", syscall.EPERM},
		{"pkg", "jj_upper", "../.JJ/repo", syscall.EPERM},
		{"", "gitignore_target", ".gitignore", syscall.EPERM},
		{"", ".git", "main.go", syscall.EPERM},
		{"", ".GITIGNORE", "main.go", syscall.EPERM},
		{"", "empty_target", "", syscall.EINVAL},
		{"", "nul_target", "a\x00b", syscall.EINVAL},
		{"", "../badname", "main.go", syscall.EINVAL},
	}
	for _, tc := range cases {
		if got := validateSymlinkTarget(tc.parent, tc.name, tc.target, hidden); got != tc.want {
			t.Errorf("validateSymlinkTarget(%q, %q, %q) = %v, want %v", tc.parent, tc.name, tc.target, got, tc.want)
		}
	}
}

func validateSymlinkTarget(parentRelPath, linkName, target string, hidden map[string]struct{}) syscall.Errno {
	return validateSymlinkTargetForPolicy(parentRelPath, linkName, target, hidden, config.VCSMask, false)
}

func newShareSlot(slotID uint64, guestName, hostPath string, isFile bool, fileName string, pr *pinnedRoot, hidden map[string]struct{}, readOnly bool, policy config.VCSPolicy) *shareSlot {
	return newShareSlotWithIDMap(slotID, guestName, hostPath, isFile, fileName, pr, hidden, readOnly, policy, guestIDMap{})
}

func mountWorkspaceHub(mntDir, sockPath string, initial []HubShareConfig, dataDir string) (*WorkspaceHub, *fuse.Server, io.Closer, error) {
	return mountWorkspaceHubWithOptions(mntDir, sockPath, initial, HubOptions{
		DataDir:          dataDir,
		AllowOutsideHome: true,
	})
}

// initTestNodeFS attaches root to an in-memory FUSE tree for direct node calls.
func initTestNodeFS(root fs.InodeEmbedder) {
	// NewNodeFS initializes the embedded inode on root for direct unit calls.
	_ = fs.NewNodeFS(root, &fs.Options{})
}

// releaseIgnoreErr releases a test FUSE handle during cleanup or after revocation checks.
// The helper ignores release errno because callers already checked prior handle state.
func releaseIgnoreErr(ctx context.Context, r fs.FileReleaser) {
	if r != nil {
		// Cleanup ignores release errno after test assertions finish.
		_ = r.Release(ctx)
	}
}

// mustRelease releases a test FUSE handle and fails the test on non-zero errno.
func mustRelease(t *testing.T, ctx context.Context, r fs.FileReleaser) {
	t.Helper()
	if errNo := r.Release(ctx); errNo != 0 {
		t.Fatalf("Release handle failed: %v", errNo)
	}
}

// unmountIgnoreErr unmounts a test FUSE server during cleanup.
// The helper ignores unmount errors because teardown may run after explicit unmount.
func unmountIgnoreErr(server *fuse.Server) {
	if server != nil {
		// Cleanup ignores unmount errors when the mount already exited.
		_ = server.Unmount()
	}
}

func newTestFilteredRoot(t *testing.T) (srcDir string, root *filteredNode) {
	t.Helper()
	srcDir = filepath.Join(t.TempDir(), "share")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pr, _, err := newPinnedRoot(srcDir)
	if err != nil {
		t.Fatalf("newPinnedRoot: %v", err)
	}
	t.Cleanup(pr.Close)

	hidden := buildHiddenSet(defaultHiddenEntries())
	root = &filteredNode{
		root:   pr,
		hidden: hidden,
		isRoot: true,
	}
	root.rootNode = root
	initTestNodeFS(root)
	return srcDir, root
}

func TestFilteredNodeKernelSyscallsAndSecurityBoundaries(t *testing.T) {
	ctx := context.Background()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "host-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("DO-NOT-TOUCH"), 0o600); err != nil {
		t.Fatal(err)
	}

	srcDir, root := newTestFilteredRoot(t)

	// Seed VCS directories/files (including uppercase .GIT), .github, regular files, and host symlinks.
	for _, dir := range []string{".git", ".GIT", ".jj", ".github", "pkg"} {
		if err := os.MkdirAll(filepath.Join(srcDir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(srcDir, ".git", "config"), []byte("git-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, ".gitignore"), []byte("*.key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, ".gitmodules"), []byte("[submodule]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(srcDir, "escape_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".git/config", filepath.Join(srcDir, "vcs_link")); err != nil {
		t.Fatal(err)
	}

	// 1. Readdir hides .git, .GIT, .jj, .gitignore, .gitmodules while keeping .github, main.go, pkg, and symlinks.
	stream, errno := root.Readdir(ctx)
	if errno != 0 {
		t.Fatalf("Readdir: %v", errno)
	}
	var gotNames []string
	for stream.HasNext() {
		de, dErrno := stream.Next()
		if dErrno != 0 {
			t.Fatalf("stream.Next: %v", dErrno)
		}
		if de.Name == "." || de.Name == ".." {
			continue
		}
		gotNames = append(gotNames, de.Name)
	}
	stream.Close()
	slices.Sort(gotNames)
	wantNames := []string{".github", "escape_link", "main.go", "pkg", "vcs_link"}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("Readdir names = %v, want %v", gotNames, wantNames)
	}

	// 2. Lookup blocks all VCS entries case-insensitively with ENOENT, while allowing .github.
	for _, hiddenName := range []string{".git", ".GIT", ".jj", ".JJ", ".gitignore", ".GITIGNORE", ".gitmodules"} {
		var out fuse.EntryOut
		if _, lErrno := root.Lookup(ctx, hiddenName, &out); lErrno != syscall.ENOENT {
			t.Errorf("Lookup(%q) = %v, want ENOENT", hiddenName, lErrno)
		}
	}
	var ghOut fuse.EntryOut
	if _, lErrno := root.Lookup(ctx, ".github", &ghOut); lErrno != 0 {
		t.Fatalf("Lookup(.github) failed: %v", lErrno)
	}

	// 3. Write operations onto VCS names fail with EPERM.
	var entryOut fuse.EntryOut
	if _, _, _, cErrno := root.Create(ctx, ".gitignore", syscall.O_CREAT|syscall.O_WRONLY, 0o644, &entryOut); cErrno != syscall.EPERM {
		t.Errorf("Create(.gitignore) = %v, want EPERM", cErrno)
	}
	if _, mErrno := root.Mkdir(ctx, ".GIT", 0o755, &entryOut); mErrno != syscall.EPERM {
		t.Errorf("Mkdir(.GIT) = %v, want EPERM", mErrno)
	}
	if rErrno := root.Unlink(ctx, ".gitignore"); rErrno != syscall.EPERM {
		t.Errorf("Unlink(.gitignore) = %v, want EPERM", rErrno)
	}
	if rErrno := root.Rmdir(ctx, ".git"); rErrno != syscall.EPERM {
		t.Errorf("Rmdir(.git) = %v, want EPERM", rErrno)
	}

	// 4. Pre-existing unsafe host symlinks cannot be read, overwritten via Create, or chmod/truncated via Setattr.
	escapeIno, lErrno := root.Lookup(ctx, "escape_link", &entryOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(escape_link): %v", lErrno)
	}
	// Verify an unattached/unlinked child node fails closed with ENOENT before attachment.
	if _, rlErrno := escapeIno.Operations().(*filteredNode).Readlink(ctx); rlErrno != syscall.ENOENT {
		t.Errorf("unattached child Readlink = %v, want ENOENT", rlErrno)
	}
	root.AddChild("escape_link", escapeIno, true)
	escapeNode := escapeIno.Operations().(*filteredNode)
	if _, rlErrno := escapeNode.Readlink(ctx); rlErrno != syscall.EPERM {
		t.Errorf("Readlink(escape_link) = %v, want EPERM", rlErrno)
	}
	vcsLinkIno, lErrno := root.Lookup(ctx, "vcs_link", &entryOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(vcs_link): %v", lErrno)
	}
	root.AddChild("vcs_link", vcsLinkIno, true)
	if _, rlErrno := vcsLinkIno.Operations().(*filteredNode).Readlink(ctx); rlErrno != syscall.EPERM {
		t.Errorf("Readlink(vcs_link) = %v, want EPERM", rlErrno)
	}
	if _, _, _, cErrno := root.Create(ctx, "escape_link", syscall.O_WRONLY|syscall.O_TRUNC, 0o644, &entryOut); cErrno == 0 {
		t.Fatal("Create(escape_link) unexpectedly succeeded and followed symlink")
	}
	var attrOut fuse.AttrOut
	setIn := fuse.SetAttrIn{}
	setIn.Valid = fuse.FATTR_MODE | fuse.FATTR_SIZE
	setIn.Mode = 0o777
	setIn.Size = 0
	if sErrno := escapeNode.Setattr(ctx, nil, &setIn, &attrOut); sErrno == 0 {
		t.Fatal("Setattr on symlink unexpectedly succeeded")
	}
	// Verify outsideFile content and mode were untouched.
	outsideBytes, err := os.ReadFile(outsideFile)
	if err != nil || string(outsideBytes) != "DO-NOT-TOUCH" {
		t.Fatalf("outside host file modified: %q (%v)", string(outsideBytes), err)
	}

	// 5. Symlink allows safe relative intra-share links and rejects unsafe targets.
	safeIno, sErrno := root.Symlink(ctx, "main.go", "safe_link", &entryOut)
	if sErrno != 0 {
		t.Fatalf("Symlink(safe_link -> main.go) failed: %v", sErrno)
	}
	root.AddChild("safe_link", safeIno, true)
	if target, rlErrno := safeIno.Operations().(*filteredNode).Readlink(ctx); rlErrno != 0 || string(target) != "main.go" {
		t.Errorf("Readlink(safe_link) = (%q, %v), want (main.go, 0)", string(target), rlErrno)
	}
	for _, badTarget := range []string{"/etc/passwd", "../outside", ".git/config", ".gitignore"} {
		if _, bErrno := root.Symlink(ctx, badTarget, "bad_sym", &entryOut); bErrno != syscall.EPERM {
			t.Errorf("Symlink(target=%q) = %v, want EPERM", badTarget, bErrno)
		}
	}

	// 6. Mknod blocks FIFOs and device nodes with EPERM, and allows regular files while stripping setuid/setgid.
	for _, badMode := range []uint32{
		syscall.S_IFIFO | 0o600,
		syscall.S_IFSOCK | 0o600,
		syscall.S_IFCHR | 0o600,
		syscall.S_IFBLK | 0o600,
	} {
		if _, mkErrno := root.Mknod(ctx, "special", badMode, 0, &entryOut); mkErrno != syscall.EPERM {
			t.Errorf("Mknod(mode=%#o) = %v, want EPERM", badMode, mkErrno)
		}
	}
	if _, mkErrno := root.Mknod(ctx, "mknod_reg.txt", syscall.S_IFREG|syscall.S_ISUID|syscall.S_ISGID|0o644, 0, &entryOut); mkErrno != 0 {
		t.Fatalf("Mknod(S_IFREG) failed: %v", mkErrno)
	}
	stReg, err := os.Lstat(filepath.Join(srcDir, "mknod_reg.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if stReg.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		t.Errorf("expected setuid/setgid bits to be stripped on Mknod, got mode %v", stReg.Mode())
	}

	// 7. Create strips setuid/setgid, wraps handle in safeFile (no PassthroughFd or Ioctl),
	// rejects setuid/chown in Setattr, and supports chmod on mode 0000 regular files.
	createdIno, fh, _, cErrno := root.Create(ctx, "created.txt", syscall.O_CREAT|syscall.O_RDWR, syscall.S_ISUID|syscall.S_ISGID|0o600, &entryOut)
	if cErrno != 0 {
		t.Fatalf("Create(created.txt): %v", cErrno)
	}
	if _, ok := fh.(fs.FilePassthroughFder); ok {
		t.Error("safeFile must not expose FilePassthroughFder")
	}
	if _, ok := fh.(fs.FileIoctler); ok {
		t.Error("safeFile must not expose FileIoctler")
	}
	if relCaller, ok := fh.(fs.FileReleaser); ok {
		mustRelease(t, ctx, relCaller)
	}
	root.AddChild("created.txt", createdIno, true)
	createdNode := createdIno.Operations().(*filteredNode)

	// Setattr with setuid must fail with EPERM.
	suidIn := fuse.SetAttrIn{}
	suidIn.Valid = fuse.FATTR_MODE
	suidIn.Mode = syscall.S_ISUID | 0o755
	if errNo := createdNode.Setattr(ctx, nil, &suidIn, &attrOut); errNo != syscall.EPERM {
		t.Errorf("Setattr(S_ISUID) = %v, want EPERM", errNo)
	}
	// Setattr with cross-UID chown must fail with EPERM.
	chownIn := fuse.SetAttrIn{}
	chownIn.Valid = fuse.FATTR_UID
	chownIn.Uid = uint32(os.Geteuid() + 1)
	if errNo := createdNode.Setattr(ctx, nil, &chownIn, &attrOut); errNo != syscall.EPERM {
		t.Errorf("Setattr(cross-UID) = %v, want EPERM", errNo)
	}
	// Chmod to 0000 and back to 0644 on a regular file must succeed via /proc/self/fd/<fd>.
	zeroIn := fuse.SetAttrIn{}
	zeroIn.Valid = fuse.FATTR_MODE
	zeroIn.Mode = 0
	if errNo := createdNode.Setattr(ctx, nil, &zeroIn, &attrOut); errNo != 0 {
		t.Fatalf("Setattr(0000) failed: %v", errNo)
	}
	restoreIn := fuse.SetAttrIn{}
	restoreIn.Valid = fuse.FATTR_MODE
	restoreIn.Mode = 0o644
	if errNo := createdNode.Setattr(ctx, nil, &restoreIn, &attrOut); errNo != 0 {
		t.Fatalf("Setattr(0644 on 0000 file) failed: %v", errNo)
	}

	// 8. Non-user xattrs fail with EPERM on Setxattr, Getxattr, and Removexattr.
	for _, blockedAttr := range []string{"security.capability", "system.posix_acl_access", "trusted.overlay.opaque", "user."} {
		if xErrno := createdNode.Setxattr(ctx, blockedAttr, []byte("v"), 0); xErrno != syscall.EPERM {
			t.Errorf("Setxattr(%q) = %v, want EPERM", blockedAttr, xErrno)
		}
		if xErrno := createdNode.Removexattr(ctx, blockedAttr); xErrno != syscall.EPERM {
			t.Errorf("Removexattr(%q) = %v, want EPERM", blockedAttr, xErrno)
		}
		if _, xErrno := createdNode.Getxattr(ctx, blockedAttr, make([]byte, 16)); xErrno != syscall.ENODATA {
			t.Errorf("Getxattr(%q) = %v, want ENODATA", blockedAttr, xErrno)
		}
	}

	// 9. Exhaustive check across all 22 defaultHiddenEntries(), OpendirHandle, Open/Link/Rename escapes, FIFOs, and safeFile.Setattr.
	pkgIno, lErrno := root.Lookup(ctx, "pkg", &entryOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(pkg): %v", lErrno)
	}
	root.AddChild("pkg", pkgIno, true)
	pkgNode := pkgIno.Operations().(*filteredNode)

	mainIno, lErrno := root.Lookup(ctx, "main.go", &entryOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(main.go): %v", lErrno)
	}
	root.AddChild("main.go", mainIno, true)
	mainNode := mainIno.Operations().(*filteredNode)

	for _, vcsName := range defaultHiddenEntries() {
		for _, cand := range []string{vcsName, filepath.Base(vcsName)} {
			if _, errNo := root.Lookup(ctx, cand, &entryOut); errNo != syscall.ENOENT {
				t.Errorf("Lookup(%q) = %v, want ENOENT", cand, errNo)
			}
			if _, _, _, errNo := pkgNode.Create(ctx, cand, syscall.O_CREAT|syscall.O_WRONLY, 0o644, &entryOut); errNo != syscall.EPERM {
				t.Errorf("nested Create(%q) = %v, want EPERM", cand, errNo)
			}
			if _, errNo := pkgNode.Mkdir(ctx, cand, 0o755, &entryOut); errNo != syscall.EPERM {
				t.Errorf("nested Mkdir(%q) = %v, want EPERM", cand, errNo)
			}
			if _, errNo := pkgNode.Link(ctx, mainNode, cand, &entryOut); errNo != syscall.EPERM {
				t.Errorf("nested Link(%q) = %v, want EPERM", cand, errNo)
			}
			if errNo := root.Rename(ctx, "main.go", pkgNode, cand, 0); errNo != syscall.EPERM {
				t.Errorf("Rename(main.go -> pkg/%s) = %v, want EPERM", cand, errNo)
			}
			if errNo := root.Rename(ctx, cand, pkgNode, "stolen", 0); errNo != syscall.EPERM {
				t.Errorf("Rename(%s -> pkg/stolen) = %v, want EPERM", cand, errNo)
			}
		}
	}

	// OpendirHandle must omit hidden entries and hide FilePassthroughFder and FileIoctler.
	dirFH, _, odErrno := root.OpendirHandle(ctx, 0)
	if odErrno != 0 {
		t.Fatalf("OpendirHandle: %v", odErrno)
	}
	if _, ok := dirFH.(fs.FilePassthroughFder); ok {
		t.Error("filteredDir must not expose FilePassthroughFder")
	}
	if _, ok := dirFH.(fs.FileIoctler); ok {
		t.Error("filteredDir must not expose FileIoctler")
	}
	if rde, ok := dirFH.(fs.FileReaddirenter); ok {
		for {
			de, rErrno := rde.Readdirent(ctx)
			if rErrno != 0 {
				t.Fatalf("Readdirent: %v", rErrno)
			}
			if de == nil {
				break
			}
			if isHiddenEntry(de.Name, root.hidden) {
				t.Errorf("OpendirHandle leaked hidden VCS entry %q", de.Name)
			}
		}
	}
	if relDir, ok := dirFH.(fs.FileReleasedirer); ok {
		relDir.Releasedir(ctx, 0)
	}

	// Open on pre-existing host symlink and pre-existing host FIFO must fail.
	if _, _, oErrno := escapeNode.Open(ctx, syscall.O_RDONLY); oErrno == 0 {
		t.Error("Open(escape_link) unexpectedly succeeded")
	}
	if err := os.Symlink(outsideDir, filepath.Join(srcDir, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	escDirIno, lErrno := root.Lookup(ctx, "escape_dir", &entryOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(escape_dir): %v", lErrno)
	}
	root.AddChild("escape_dir", escDirIno, true)
	if _, travErrno := escDirIno.Operations().(*filteredNode).Lookup(ctx, "host-secret.txt", &entryOut); travErrno == 0 {
		t.Fatal("Lookup through symlinked host directory unexpectedly succeeded")
	}

	// Link on a symlink must fail with EPERM, and cross-root Link/Rename must fail with EXDEV.
	if _, lkErrno := root.Link(ctx, escapeNode, "hardlinked_sym", &entryOut); lkErrno != syscall.EPERM {
		t.Errorf("Link(escape_link) = %v, want EPERM", lkErrno)
	}
	_, otherRoot := newTestFilteredRoot(t)
	if _, lkErrno := otherRoot.Link(ctx, mainNode, "cross_link", &entryOut); lkErrno != syscall.EXDEV {
		t.Errorf("cross-root Link = %v, want EXDEV", lkErrno)
	}
	if rnErrno := root.Rename(ctx, "main.go", otherRoot, "cross_rename", 0); rnErrno != syscall.EXDEV {
		t.Errorf("cross-root Rename = %v, want EXDEV", rnErrno)
	}

	// Pre-existing host FIFO cannot be opened through FilteredNode.Open.
	hostFIFO := filepath.Join(srcDir, "host.fifo")
	if err := syscall.Mkfifo(hostFIFO, 0o600); err == nil {
		fifoIno, fErrno := root.Lookup(ctx, "host.fifo", &entryOut)
		if fErrno != 0 {
			t.Fatalf("Lookup(host.fifo): %v", fErrno)
		}
		root.AddChild("host.fifo", fifoIno, true)
		if _, _, openErr := fifoIno.Operations().(*filteredNode).Open(ctx, syscall.O_RDONLY|syscall.O_NONBLOCK); openErr != syscall.EPERM {
			t.Errorf("Open(host.fifo) = %v, want EPERM", openErr)
		}
	}

	// Mkdir strips S_ISUID and S_ISGID, and open-handle safeFile.Setattr blocks S_ISUID and cross-UID chown.
	if _, mkErrno := root.Mkdir(ctx, "suid_dir", syscall.S_ISUID|syscall.S_ISGID|0o755, &entryOut); mkErrno != 0 {
		t.Fatalf("Mkdir(suid_dir): %v", mkErrno)
	}
	stDir, err := os.Lstat(filepath.Join(srcDir, "suid_dir"))
	if err != nil {
		t.Fatal(err)
	}
	if stDir.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		t.Errorf("expected Mkdir to strip setuid/setgid, got %v", stDir.Mode())
	}

	openFH, _, oErrno := createdNode.Open(ctx, syscall.O_RDWR)
	if oErrno != 0 {
		t.Fatalf("Open(created.txt): %v", oErrno)
	}
	sfAttr := openFH.(fs.FileSetattrer)
	if errNo := sfAttr.Setattr(ctx, &suidIn, &attrOut); errNo != syscall.EPERM {
		t.Errorf("safeFile.Setattr(S_ISUID) = %v, want EPERM", errNo)
	}
	if errNo := sfAttr.Setattr(ctx, &chownIn, &attrOut); errNo != syscall.EPERM {
		t.Errorf("safeFile.Setattr(cross-UID) = %v, want EPERM", errNo)
	}
	if relCaller, ok := openFH.(fs.FileReleaser); ok {
		mustRelease(t, ctx, relCaller)
	}

	// Symlink nodes reject xattr operations and return 0 bytes for Listxattr.
	safeNode := safeIno.Operations().(*filteredNode)
	if xErr := safeNode.Setxattr(ctx, "user.tag", []byte("1"), 0); xErr != syscall.EPERM {
		t.Errorf("Setxattr on symlink = %v, want EPERM", xErr)
	}
	if sz, xErr := safeNode.Listxattr(ctx, nil); xErr != 0 || sz != 0 {
		t.Errorf("Listxattr on symlink = (%d, %v), want (0, 0)", sz, xErr)
	}
}

func mountTestFS(t *testing.T) (srcDir, mntDir string) {
	t.Helper()
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skipf("/dev/fuse unavailable: %v", err)
	}

	base := t.TempDir()
	srcDir = filepath.Join(base, "src")
	mntDir = filepath.Join(base, "mnt")

	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.MkdirAll(mntDir, 0o755); err != nil {
		t.Fatalf("mkdir mnt: %v", err)
	}

	server, err := mount(srcDir, mntDir, defaultHiddenEntries())
	if err != nil {
		t.Skipf("FUSE mount not permitted in test environment: %v", err)
	}
	t.Cleanup(func() {
		unmountIgnoreErr(server)
		server.Wait()
	})

	return srcDir, mntDir
}

func TestVCSHidingAndWriteProtection(t *testing.T) {
	srcDir, mntDir := mountTestFS(t)

	// Populate source directory with VCS metadata and regular files.
	for _, vcs := range defaultHiddenEntries() {
		vcsPath := filepath.Join(srcDir, vcs)
		if err := os.MkdirAll(vcsPath, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", vcs, err)
		}
		if err := os.WriteFile(filepath.Join(vcsPath, "config"), []byte("secret"), 0o600); err != nil {
			t.Fatalf("write %s/config: %v", vcs, err)
		}
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	subDir := filepath.Join(srcDir, "pkg")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir pkg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "lib.go"), []byte("package pkg\n"), 0o644); err != nil {
		t.Fatalf("write pkg/lib.go: %v", err)
	}

	// 1. ReadDir at root must only show visible entries ("main.go", "pkg").
	entries, err := os.ReadDir(mntDir)
	if err != nil {
		t.Fatalf("ReadDir(mntDir): %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	wantNames := []string{"main.go", "pkg"}
	if !slices.Equal(names, wantNames) {
		t.Fatalf("ReadDir names = %v, want %v", names, wantNames)
	}

	// 2. Direct lookup/stat of hidden entries at root must fail with ENOENT.
	for _, vcs := range defaultHiddenEntries() {
		_, err := os.Stat(filepath.Join(mntDir, vcs))
		if !errors.Is(err, syscall.ENOENT) {
			t.Errorf("Stat(%s) = %v, want ENOENT", vcs, err)
		}
		_, err = os.Stat(filepath.Join(mntDir, vcs, "config"))
		if !errors.Is(err, syscall.ENOENT) {
			t.Errorf("Stat(%s/config) = %v, want ENOENT", vcs, err)
		}
	}

	// 3. Creating, linking, symlinking, removing, or renaming onto a hidden VCS name must fail with EPERM/ENOENT.
	if err := os.Mkdir(filepath.Join(mntDir, ".git"), 0o755); !errors.Is(err, syscall.EPERM) {
		t.Errorf("Mkdir(.git) = %v, want EPERM", err)
	}
	if err := os.WriteFile(filepath.Join(mntDir, ".jj"), []byte("x"), 0o644); !errors.Is(err, syscall.EPERM) {
		t.Errorf("WriteFile(.jj) = %v, want EPERM", err)
	}
	if err := syscall.Mknod(filepath.Join(mntDir, ".bzr"), syscall.S_IFIFO|0o600, 0); !errors.Is(err, syscall.EPERM) {
		t.Errorf("Mknod(.bzr) = %v, want EPERM", err)
	}
	if err := os.Symlink("main.go", filepath.Join(mntDir, ".svn")); !errors.Is(err, syscall.EPERM) {
		t.Errorf("Symlink(.svn) = %v, want EPERM", err)
	}
	if err := os.Link(filepath.Join(mntDir, "main.go"), filepath.Join(mntDir, ".hg")); !errors.Is(err, syscall.EPERM) {
		t.Errorf("Link(.hg) = %v, want EPERM", err)
	}
	if err := syscall.Rmdir(filepath.Join(mntDir, ".git")); !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EPERM) {
		t.Errorf("Rmdir(.git) = %v, want ENOENT or EPERM", err)
	}
	if err := syscall.Unlink(filepath.Join(mntDir, ".git")); !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.EPERM) {
		t.Errorf("Unlink(.git) = %v, want ENOENT or EPERM", err)
	}
	// Rename from root onto .git
	if err := os.Rename(filepath.Join(mntDir, "main.go"), filepath.Join(mntDir, ".git")); !errors.Is(err, syscall.EPERM) {
		t.Errorf("Rename(main.go -> .git) = %v, want EPERM", err)
	}
	// Rename from subdirectory onto root .git
	if err := os.Rename(filepath.Join(mntDir, "pkg", "lib.go"), filepath.Join(mntDir, ".git")); !errors.Is(err, syscall.EPERM) {
		t.Errorf("Rename(pkg/lib.go -> .git) = %v, want EPERM", err)
	}
	// Nested .git inside a subdirectory must also be blocked.
	if err := os.Mkdir(filepath.Join(mntDir, "pkg", ".git"), 0o755); !errors.Is(err, syscall.EPERM) {
		t.Errorf("Mkdir(pkg/.git) = %v, want EPERM", err)
	}

	// 4. Normal file creation and modification in root and subdirectories must succeed.
	newFile := filepath.Join(mntDir, "added.txt")
	if err := os.WriteFile(newFile, []byte("hello"), 0o644); err != nil {
		t.Fatalf("WriteFile(added.txt): %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(srcDir, "added.txt"))
	if err != nil || string(raw) != "hello" {
		t.Fatalf("host file added.txt content = %q (err=%v), want %q", string(raw), err, "hello")
	}

	// Host .git/config must remain completely intact.
	gitCfg, err := os.ReadFile(filepath.Join(srcDir, ".git", "config"))
	if err != nil || string(gitCfg) != "secret" {
		t.Fatalf("host .git/config = %q (err=%v), want %q", string(gitCfg), err, "secret")
	}
}

func TestDirectoryFDLifecycleAndSeekdir(t *testing.T) {
	srcDir, mntDir := mountTestFS(t)

	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatalf("write b.txt: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}

	countOpenFDs := func() int {
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatalf("ReadDir(/proc/self/fd): %v", err)
		}
		return len(fds)
	}

	// Warm up a single ReadDir, then measure FD count across 60 iterations to
	// verify Releasedir is properly forwarded and no host directory FDs leak.
	if _, err := os.ReadDir(mntDir); err != nil {
		t.Fatalf("warmup ReadDir: %v", err)
	}
	beforeFDs := countOpenFDs()
	for range 60 {
		list, err := os.ReadDir(mntDir)
		if err != nil {
			t.Fatalf("ReadDir iteration: %v", err)
		}
		if len(list) != 2 {
			t.Fatalf("ReadDir count = %d, want 2", len(list))
		}
	}
	afterFDs := countOpenFDs()
	// Allow a small variance of +/- 2 FDs for runtime background activity,
	// whereas a leak of 60 FDs would increase afterFDs by ~60.
	if afterFDs > beforeFDs+3 {
		t.Fatalf("detected FD leak: open FDs grew from %d to %d after 60 ReadDir calls", beforeFDs, afterFDs)
	}

	// Verify Seekdir (rewinddir via Seek(0, io.SeekStart)) on an open directory handle.
	dirFile, err := os.Open(mntDir)
	if err != nil {
		t.Fatalf("Open(mntDir): %v", err)
	}
	defer closeIgnoreErr(dirFile)

	firstPass, err := dirFile.Readdirnames(-1)
	if err != nil {
		t.Fatalf("first Readdirnames: %v", err)
	}
	if len(firstPass) != 2 {
		t.Fatalf("firstPass = %v, want 2 entries", firstPass)
	}

	if _, err := dirFile.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek(0, SeekStart) on directory failed: %v", err)
	}

	secondPass, err := dirFile.Readdirnames(-1)
	if err != nil {
		t.Fatalf("second Readdirnames after Seek(0): %v", err)
	}
	slices.Sort(firstPass)
	slices.Sort(secondPass)
	if !slices.Equal(firstPass, secondPass) {
		t.Fatalf("secondPass after rewind = %v, want %v", secondPass, firstPass)
	}
}

func TestXattrBlockingOnRootAndSubdirs(t *testing.T) {
	srcDir, mntDir := mountTestFS(t)

	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	subFile := filepath.Join(mntDir, "sub", "file.txt")
	if err := os.WriteFile(subFile, []byte("data"), 0o644); err != nil {
		t.Fatalf("write sub/file.txt: %v", err)
	}

	// Verify direct FilteredNode handler enforcement for all protected prefixes.
	_, fn := newTestFilteredRoot(t)
	for _, attr := range []string{"security.capability", "security.selinux", "system.posix_acl_access", "system.posix_acl_default"} {
		if errno := fn.Setxattr(context.Background(), attr, []byte("val"), 0); errno != syscall.EPERM {
			t.Errorf("FilteredNode.Setxattr(%q) = %v, want EPERM", attr, errno)
		}
		if errno := fn.Removexattr(context.Background(), attr); errno != syscall.EPERM {
			t.Errorf("FilteredNode.Removexattr(%q) = %v, want EPERM", attr, errno)
		}
	}

	// Verify end-to-end through the mounted FUSE filesystem.
	// The Linux VFS pre-validates binary structs for security.capability and
	// system.posix_acl_* on setxattr, whereas security.custom and removexattr
	// reach our FUSE handler directly and must return EPERM.
	if err := syscall.Setxattr(subFile, "security.custom", []byte("val"), 0); !errors.Is(err, syscall.EPERM) {
		t.Errorf("Setxattr(security.custom) on child file = %v, want EPERM", err)
	}
	if err := syscall.Setxattr(mntDir, "security.custom", []byte("val"), 0); !errors.Is(err, syscall.EPERM) {
		t.Errorf("Setxattr(security.custom) on root dir = %v, want EPERM", err)
	}
	for _, attr := range []string{"security.capability", "security.custom", "system.posix_acl_access"} {
		if err := syscall.Removexattr(subFile, attr); !errors.Is(err, syscall.EPERM) {
			t.Errorf("Removexattr(%q) on child file = %v, want EPERM", attr, err)
		}
		if err := syscall.Removexattr(mntDir, attr); !errors.Is(err, syscall.EPERM) {
			t.Errorf("Removexattr(%q) on root dir = %v, want EPERM", attr, err)
		}
	}
}

func TestUnmountAndClean(t *testing.T) {
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skipf("/dev/fuse unavailable: %v", err)
	}

	base := t.TempDir()
	srcDir := filepath.Join(base, "src")
	filterRoot := filepath.Join(base, "filters")
	mntDir := filepath.Join(filterRoot, "0")

	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.MkdirAll(mntDir, 0o755); err != nil {
		t.Fatalf("mkdir mnt: %v", err)
	}

	server, err := mount(srcDir, mntDir, defaultHiddenEntries())
	if err != nil {
		t.Skipf("FUSE mount not permitted: %v", err)
	}
	defer func() {
		unmountIgnoreErr(server)
	}()

	if err := mounttab.TeardownFilterDir(filterRoot, nil); err != nil {
		t.Fatalf("TeardownFilterDir(%q): %v", filterRoot, err)
	}
	server.Wait()

	if _, err := os.Stat(filterRoot); !os.IsNotExist(err) {
		t.Fatalf("expected filterRoot %q to be removed, stat err = %v", filterRoot, err)
	}
}

func TestRunMainValidationAndStartSubprocess(t *testing.T) {
	if rc := RunMain([]string{"-invalid-flag"}); rc != 2 {
		t.Errorf("RunMain(-invalid-flag) = %d, want 2", rc)
	}
	if rc := RunMain(nil); rc != 2 {
		t.Errorf("RunMain(nil) = %d, want 2", rc)
	}
	if rc := RunMain([]string{"-src", "/nonexistent-agbox-src", "-mnt", t.TempDir()}); rc != 1 {
		t.Errorf("RunMain(nonexistent) = %d, want 1", rc)
	}

	// Test StartSubprocess failure when binary exits immediately or mountpoint is a symlink.
	base := t.TempDir()
	pidFile := filepath.Join(base, "m0.pid")
	if _, err := StartSubprocess("/bin/false", base, filepath.Join(base, "m0"), pidFile, true); err == nil {
		t.Error("expected error when filter subprocess exits before mounting")
	}
	symMnt := filepath.Join(base, "sym-mnt")
	if err := os.Symlink(base, symMnt); err != nil {
		t.Fatal(err)
	}
	if _, err := StartSubprocess("/bin/false", base, symMnt, pidFile, true); err == nil {
		t.Error("expected StartSubprocess to reject symlinked mountpoint")
	}
}

func TestProjectSkillsAndRulesPassThroughFUSEWhileVCSRemainsMasked(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)

	for _, dir := range []string{
		".git",
		".jj",
		".agents/skills/review",
		".opencode/skills/lint",
	} {
		if err := os.MkdirAll(filepath.Join(srcDir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for rel, body := range map[string]string{
		".git/config":                    "[core]\n",
		".agents/skills/review/SKILL.md": "---\nname: review\ndescription: Code review\n---\n",
		".opencode/skills/lint/SKILL.md": "---\nname: lint\ndescription: Lint helper\n---\n",
		"GEMINI.md":                      "# Project rules\n",
		"AGENTS.md":                      "# Agent instructions\n",
	} {
		if err := os.WriteFile(filepath.Join(srcDir, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Verify FilteredNode Lookup exposes .agents, .opencode, GEMINI.md, and AGENTS.md while hiding .git and .jj.
	for _, allowed := range []string{".agents", ".opencode", "GEMINI.md", "AGENTS.md"} {
		var out fuse.EntryOut
		if _, errno := root.Lookup(ctx, allowed, &out); errno != 0 {
			t.Errorf("Lookup(%q) = %v, want 0", allowed, errno)
		}
	}
	for _, masked := range []string{".git", ".jj"} {
		var out fuse.EntryOut
		if _, errno := root.Lookup(ctx, masked, &out); errno != syscall.ENOENT {
			t.Errorf("Lookup(%q) = %v, want ENOENT", masked, errno)
		}
	}

	// If kernel FUSE mounting is available, verify full path read/write through the live mount.
	if _, err := os.Stat("/dev/fuse"); err != nil {
		return
	}
	mntDir := filepath.Join(t.TempDir(), "mnt")
	if err := os.MkdirAll(mntDir, 0o755); err != nil {
		t.Fatal(err)
	}
	server, err := mount(srcDir, mntDir, defaultHiddenEntries())
	if err != nil {
		return
	}
	defer func() {
		unmountIgnoreErr(server)
		server.Wait()
	}()

	for _, rel := range []string{
		".agents/skills/review/SKILL.md",
		".opencode/skills/lint/SKILL.md",
		"GEMINI.md",
		"AGENTS.md",
	} {
		raw, rErr := os.ReadFile(filepath.Join(mntDir, rel))
		if rErr != nil || len(raw) == 0 {
			t.Errorf("ReadFile(%s) through FUSE = (%q, %v)", rel, string(raw), rErr)
		}
	}
	if _, gErr := os.Stat(filepath.Join(mntDir, ".git")); !os.IsNotExist(gErr) {
		t.Errorf("expected .git to be hidden through FUSE mount, got err=%v", gErr)
	}
	newSkillDir := filepath.Join(mntDir, ".agents", "skills", "created-in-guest")
	if err := os.MkdirAll(newSkillDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%s) through FUSE: %v", newSkillDir, err)
	}
	if err := os.WriteFile(filepath.Join(newSkillDir, "SKILL.md"), []byte("# Guest skill\n"), 0o644); err != nil {
		t.Fatalf("WriteFile SKILL.md through FUSE: %v", err)
	}
	if _, sErr := os.Stat(filepath.Join(srcDir, ".agents", "skills", "created-in-guest", "SKILL.md")); sErr != nil {
		t.Errorf("expected guest-created skill to persist in host share: %v", sErr)
	}
}

func TestVCSHookProtectionAndPolicySymlinks(t *testing.T) {
	hidden := buildHiddenSet(defaultHiddenEntries())

	// Hook and executable config path detection across Git, Jujutsu, SVN, Darcs, Pijul, Mercurial, Sapling, and Bazaar.
	for _, protected := range []string{
		".git/hooks",
		".git/hooks/pre-commit",
		".GIT/HOOKS/post-checkout",
		"sub/.git/hooks/pre-push",
		".git/modules/sub/hooks/commit-msg",
		".git/worktrees/wt1/hooks/pre-commit",
		".git/config",
		".GIT/CONFIG",
		".git/commondir",
		".git/gitdir",
		".git/modules/sub/config",
		".git/worktrees/wt1/config",
		".jj/repo/store/git/hooks/pre-commit",
		".jj/repo/store/git/config",
		".jj/repo/config.toml",
		".jj/config.toml",
		".svn/hooks/pre-commit",
		"_darcs/prefs/defaults",
		".pijul/hooks/record",
		".hg/hgrc",
		".hg/hgrc.d/ext.rc",
		".hg/hgrc-not-shared",
		".sl/config",
		".sl/hgrc",
		".bzr/branch/branch.conf",
		".bzr/branch/locations.conf",
	} {
		if !isProtectedVCSHookRelPath(protected) {
			t.Errorf("expected %q to be protected under VCSAllow", protected)
		}
	}
	for _, allowed := range []string{
		".",
		"src/hooks/useAuth.ts",
		"src/config/config.toml",
		".git/index.lock",
		".git/HEAD",
		".git/refs/heads/config",
		".git/logs/refs/heads/config",
		".git/objects/pack",
		".jj/repo/op_heads",
		".hg/store/00changelog.i",
	} {
		if isProtectedVCSHookRelPath(allowed) {
			t.Errorf("expected %q to be writable under VCSAllow", allowed)
		}
	}

	// Symlink validation under VCSAllow allows intra-repo .git/refs links while blocking .git/hooks targets and host escapes.
	if errNo := validateSymlinkTargetForPolicy("", "ref-link", ".git/HEAD", hidden, config.VCSAllow, false); errNo != 0 {
		t.Errorf("expected intra-share .git/HEAD symlink under VCSAllow to succeed, got %v", errNo)
	}
	if errNo := validateSymlinkTargetForPolicy("src", "evil-hook", "../.git/hooks/pre-commit", hidden, config.VCSAllow, false); errNo != syscall.EPERM {
		t.Errorf("expected symlink targeting .git/hooks under VCSAllow to fail with EPERM, got %v", errNo)
	}
	if errNo := validateSymlinkTargetForPolicy(".git/hooks", "pre-commit", "../../script.sh", hidden, config.VCSAllow, false); errNo != syscall.EPERM {
		t.Errorf("expected symlink inside .git/hooks under VCSAllow to fail with EPERM, got %v", errNo)
	}
	if errNo := validateSymlinkTargetForPolicy(".git/hooks", "pre-commit", "../../script.sh", hidden, config.VCSAllowHooks, false); errNo != 0 {
		t.Errorf("expected intra-share symlink inside .git/hooks under VCSAllowHooks to succeed, got %v", errNo)
	}
	if errNo := validateSymlinkTargetForPolicy(".git/hooks", "escape", "../../../etc/passwd", hidden, config.VCSAllowHooks, false); errNo != syscall.EPERM {
		t.Errorf("expected escaping symlink under VCSAllowHooks to fail with EPERM, got %v", errNo)
	}
}

func TestWorkspaceHubControlSocketPermissionsAndRevocation(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "agbox-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	roDir := filepath.Join(base, "docs-ro")
	vcsDir := filepath.Join(base, "repo-vcs")
	hooksDir := filepath.Join(base, "repo-hooks")
	hotDir := filepath.Join(base, "hot-added")
	cfgFile := filepath.Join(base, "app.yaml")
	hardFile := filepath.Join(base, "hard.txt")
	hardPeer := filepath.Join(base, "hard-peer.txt")

	for _, d := range []string{
		roDir,
		filepath.Join(roDir, ".git"),
		filepath.Join(vcsDir, ".git", "hooks"),
		filepath.Join(hooksDir, ".git", "hooks"),
		filepath.Join(hotDir, ".git"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, wf := range []struct {
		path string
		data string
		mode os.FileMode
	}{
		{filepath.Join(roDir, "readme.md"), "read-only doc\n", 0o644},
		{filepath.Join(roDir, ".git", "HEAD"), "ref: refs/heads/main\n", 0o644},
		{filepath.Join(vcsDir, "main.go"), "package main\n", 0o644},
		{filepath.Join(vcsDir, ".git", "HEAD"), "ref: refs/heads/main\n", 0o644},
		{filepath.Join(vcsDir, ".git", "hooks", "pre-commit"), "#!/bin/sh\nexit 0\n", 0o755},
		{filepath.Join(hooksDir, ".git", "hooks", "pre-commit"), "#!/bin/sh\nexit 0\n", 0o755},
		{filepath.Join(hotDir, "hello.txt"), "hot\n", 0o644},
		{filepath.Join(hotDir, ".git", "HEAD"), "ref: refs/heads/main\n", 0o644},
		{cfgFile, "port: 8080\n", 0o600},
		{hardFile, "linked\n", 0o600},
	} {
		if err := os.WriteFile(wf.path, []byte(wf.data), wf.mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(hardFile, hardPeer); err != nil {
		t.Fatal(err)
	}

	initial := []HubShareConfig{
		{GuestName: "docs", HostPath: roDir, ReadOnly: true, VCSPolicy: config.VCSMask},
		{GuestName: "repo", HostPath: vcsDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
		{GuestName: "hooksrepo", HostPath: hooksDir, ReadOnly: false, VCSPolicy: config.VCSAllowHooks},
		{GuestName: "app.yaml", HostPath: cfgFile, ReadOnly: false, VCSPolicy: config.VCSMask},
		{GuestName: "hard.txt", HostPath: hardFile, ReadOnly: true, VCSPolicy: config.VCSMask},
	}

	hub, err := NewWorkspaceHubWithOptions(initial, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()

	sockDir := filepath.Join(base, "filter")
	sockPath := filepath.Join(sockDir, "ws.sock")
	ln, err := listenVerifiedUnixSocket(sockPath, hub)
	if err != nil {
		t.Fatalf("listenVerifiedUnixSocket: %v", err)
	}
	defer closeIgnoreErr(ln)

	if err := pingHub(sockPath); err != nil {
		t.Fatalf("PingHub: %v", err)
	}
	listed, err := ListHubShares(sockPath)
	if err != nil || len(listed) != 5 {
		t.Fatalf("ListHubShares = (%+v, %v), want 5 shares", listed, err)
	}

	// Synthetic /workspace root rejects direct mutations with EROFS.
	var eOut fuse.EntryOut
	if _, _, _, errNo := hub.Create(ctx, "evil.txt", syscall.O_RDWR, 0o644, &eOut); errNo != syscall.EROFS {
		t.Errorf("hub.Create = %v, want EROFS", errNo)
	}
	if _, errNo := hub.Mkdir(ctx, "evil", 0o755, &eOut); errNo != syscall.EROFS {
		t.Errorf("hub.Mkdir = %v, want EROFS", errNo)
	}
	if errNo := hub.Rmdir(ctx, "docs"); errNo != syscall.EROFS {
		t.Errorf("hub.Rmdir = %v, want EROFS", errNo)
	}

	// Security rejections over ws.sock: duplicate name, nested path, dataDir path, ro+vcs-hooks, single-file vcs, hardlinked ro->rw.
	if _, err := AddHubShare(sockPath, HubShareConfig{GuestName: "docs", HostPath: hotDir, ReadOnly: true, VCSPolicy: config.VCSMask}); err == nil {
		t.Error("expected duplicate guest name on AddHubShare to fail")
	}
	if _, err := AddHubShare(sockPath, HubShareConfig{GuestName: "nested", HostPath: filepath.Join(vcsDir, ".git"), ReadOnly: true, VCSPolicy: config.VCSMask}); err == nil {
		t.Error("expected nested/VCS host path on AddHubShare to fail")
	}
	if _, err := AddHubShare(sockPath, HubShareConfig{GuestName: "datadir", HostPath: dataDir, ReadOnly: true, VCSPolicy: config.VCSMask}); err == nil {
		t.Error("expected dataDir overlap on AddHubShare to fail")
	}
	if _, err := AddHubShare(sockPath, HubShareConfig{GuestName: "conflict", HostPath: hotDir, ReadOnly: true, VCSPolicy: config.VCSAllowHooks}); err == nil {
		t.Error("expected ReadOnly + VCSAllowHooks on AddHubShare to fail")
	}
	roFalse := false
	if _, err := SetHubShare(sockPath, "hard.txt", &roFalse, nil, false); err == nil {
		t.Error("expected upgrading hardlinked single-file share from ro to rw to fail")
	}
	vcsAllow := config.VCSAllow
	if _, err := SetHubShare(sockPath, "app.yaml", nil, &vcsAllow, false); err == nil {
		t.Error("expected setting VCS policy on single-file share to fail")
	}

	// Verify in-process slot enforcement for docs (ro,mask) and repo (rw,vcs).
	docsSlot := hub.slots["docs"]
	docsRoot := buildRootFilteredNode(docsSlot.root, docsSlot)
	fs.NewNodeFS(docsRoot, &fs.Options{})
	if _, errNo := docsRoot.Lookup(ctx, ".git", &eOut); errNo != syscall.ENOENT {
		t.Errorf("docs(ro,mask) Lookup(.git) = %v, want ENOENT", errNo)
	}
	if _, errNo := docsRoot.Mkdir(ctx, "newdir", 0o755, &eOut); errNo != syscall.EROFS {
		t.Errorf("docs(ro,mask) Mkdir = %v, want EROFS", errNo)
	}

	repoSlot := hub.slots["repo"]
	repoRoot := buildRootFilteredNode(repoSlot.root, repoSlot)
	fs.NewNodeFS(repoRoot, &fs.Options{})
	gitIno, errNo := repoRoot.Lookup(ctx, ".git", &eOut)
	if errNo != 0 {
		t.Fatalf("repo(rw,vcs) Lookup(.git) = %v, want 0", errNo)
	}
	repoRoot.AddChild(".git", gitIno, true)
	gitNode := gitIno.Operations().(*filteredNode)
	// Writing .git/index.lock is allowed under VCSAllow, whereas .git/hooks/* is blocked with EPERM!
	_, idxFH, _, errNo := gitNode.Create(ctx, "index.lock", syscall.O_RDWR, 0o600, &eOut)
	if errNo != 0 {
		t.Fatalf("repo(rw,vcs) Create(.git/index.lock) = %v, want 0", errNo)
	}
	mustRelease(t, ctx, idxFH.(fs.FileReleaser))

	hooksIno, errNo := gitNode.Lookup(ctx, "hooks", &eOut)
	if errNo != 0 {
		t.Fatalf("repo(rw,vcs) Lookup(.git/hooks) = %v, want 0", errNo)
	}
	gitNode.AddChild("hooks", hooksIno, true)
	if eOut.Mode&0o222 != 0 {
		t.Errorf("expected .git/hooks mode bits to have write bits masked under VCSAllow, got %o", eOut.Mode)
	}
	hooksNode := hooksIno.Operations().(*filteredNode)
	if _, _, _, cErr := hooksNode.Create(ctx, "post-commit", syscall.O_RDWR, 0o755, &eOut); cErr != syscall.EPERM {
		t.Errorf("repo(rw,vcs) Create(.git/hooks/post-commit) = %v, want EPERM", cErr)
	}
	if uErr := hooksNode.Unlink(ctx, "pre-commit"); uErr != syscall.EPERM {
		t.Errorf("repo(rw,vcs) Unlink(.git/hooks/pre-commit) = %v, want EPERM", uErr)
	}
	// Deleting or renaming top-level .git under VCSAllow is also blocked with EPERM.
	if rErr := repoRoot.Rename(ctx, ".git", repoRoot, ".git-bak", 0); rErr != syscall.EPERM {
		t.Errorf("repo(rw,vcs) Rename(.git) = %v, want EPERM", rErr)
	}

	// Open writable handle tracking + non-forced rejection + forced revocation!
	hotStatus, err := AddHubShare(sockPath, HubShareConfig{
		GuestName: "hot",
		HostPath:  hotDir,
		ReadOnly:  false,
		VCSPolicy: config.VCSMask,
	})
	if err != nil || hotStatus.GuestName != "hot" {
		t.Fatalf("AddHubShare(hot) = (%+v, %v)", hotStatus, err)
	}
	hotSlot := hub.slots["hot"]
	hotRoot := buildRootFilteredNode(hotSlot.root, hotSlot)
	fs.NewNodeFS(hotRoot, &fs.Options{})
	_, openHotFH, _, errNo := hotRoot.Create(ctx, "active.txt", syscall.O_RDWR, 0o644, &eOut)
	if errNo != 0 {
		t.Fatalf("hot Create(active.txt): %v", errNo)
	}
	sfHot := openHotFH.(*safeFile)
	if nW, wErr := sfHot.Write(ctx, []byte("before"), 0); wErr != 0 || nW != 6 {
		t.Fatalf("sfHot.Write = (%d, %v)", nW, wErr)
	}

	// Downgrading rw -> ro without --force fails closed while sfHot is open.
	roTrue := true
	if _, err := SetHubShare(sockPath, "hot", &roTrue, nil, false); err == nil || !strings.Contains(err.Error(), "open writable") {
		t.Fatalf("expected non-forced SetHubShare(--ro) to fail on open writable FD, got %v", err)
	}
	// Removing share without --force fails closed while sfHot is open.
	if err := RemoveHubShare(sockPath, "hot", false); err == nil || !strings.Contains(err.Error(), "open writable") {
		t.Fatalf("expected non-forced RemoveHubShare to fail on open writable FD, got %v", err)
	}

	// Forced SetHubShare(--ro) revokes sfHot with EROFS!
	if _, err := SetHubShare(sockPath, "hot", &roTrue, nil, true); err != nil {
		t.Fatalf("SetHubShare(--ro, force=true): %v", err)
	}
	if _, wErr := sfHot.Write(ctx, []byte("after"), 0); wErr != syscall.EROFS {
		t.Errorf("sfHot.Write after forced ro downgrade = %v, want EROFS", wErr)
	}
	releaseIgnoreErr(ctx, sfHot)

	// Open a read handle and call RemoveHubShare. Subsequent Read calls return ESTALE.
	helloIno, errNo := hotRoot.Lookup(ctx, "hello.txt", &eOut)
	if errNo != 0 {
		t.Fatalf("hot Lookup(hello.txt): %v", errNo)
	}
	hotRoot.AddChild("hello.txt", helloIno, true)
	helloFH, _, errNo := helloIno.Operations().(*filteredNode).Open(ctx, syscall.O_RDONLY)
	if errNo != 0 {
		t.Fatalf("hot Open(hello.txt): %v", errNo)
	}
	if err := RemoveHubShare(sockPath, "hot", false); err != nil {
		t.Fatalf("RemoveHubShare(hot): %v", err)
	}
	buf := make([]byte, 16)
	if _, rErr := helloFH.(*safeFile).Read(ctx, buf, 0); rErr != syscall.ESTALE {
		t.Errorf("Read after RemoveHubShare = %v, want ESTALE", rErr)
	}
	releaseIgnoreErr(ctx, helloFH.(*safeFile))

	// Optional end-to-end kernel FUSE mount test when /dev/fuse is available.
	if _, err := os.Stat("/dev/fuse"); err != nil {
		return
	}
	mntDir := filepath.Join(base, "hub-mnt")
	sockPath2 := filepath.Join(base, "filter2", "ws.sock")
	if err := os.MkdirAll(mntDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hub2, server2, ln2, mErr := mountWorkspaceHub(mntDir, sockPath2, initial[:4], dataDir)
	if mErr != nil {
		t.Logf("skipping live kernel MountWorkspaceHub check: %v", mErr)
		return
	}
	defer func() {
		closeIgnoreErr(ln2)
		unmountIgnoreErr(server2)
		server2.Wait()
		hub2.CloseAll()
	}()

	// Real git commit inside mntDir/repo (:rw,vcs) must succeed while writing .git/hooks fails with EPERM!
	if _, gErr := exec.LookPath("git"); gErr == nil {
		gitInitRepo := filepath.Join(base, "real-git")
		if err := exec.Command("git", "init", gitInitRepo).Run(); err == nil {
			if _, aErr := AddHubShare(sockPath2, HubShareConfig{
				GuestName: "realgit",
				HostPath:  gitInitRepo,
				ReadOnly:  false,
				VCSPolicy: config.VCSAllow,
			}); aErr != nil {
				t.Fatalf("AddHubShare(realgit): %v", aErr)
			}
			mountedGit := filepath.Join(mntDir, "realgit")
			if err := os.WriteFile(filepath.Join(mountedGit, "hello.go"), []byte("package main\n"), 0o644); err != nil {
				t.Fatalf("write hello.go through hub FUSE: %v", err)
			}
			if out, err := exec.Command("git", "-C", mountedGit, "add", "hello.go").CombinedOutput(); err != nil {
				t.Fatalf("git add through hub FUSE failed: %v (%s)", err, string(out))
			}
			if out, err := exec.Command("git", "-C", mountedGit, "-c", "user.name=Test", "-c", "user.email=t@e.st", "commit", "-m", "test commit").CombinedOutput(); err != nil {
				t.Fatalf("git commit through hub FUSE failed: %v (%s)", err, string(out))
			}
			hookFile := filepath.Join(mountedGit, ".git", "hooks", "post-commit")
			if err := os.WriteFile(hookFile, []byte("#!/bin/sh\nid\n"), 0o755); !errors.Is(err, syscall.EPERM) {
				t.Errorf("WriteFile(.git/hooks/post-commit) on :vcs = %v, want EPERM", err)
			}
		}
	}

	// Single-file share read/write through live FUSE mount.
	rawCfg, err := os.ReadFile(filepath.Join(mntDir, "app.yaml"))
	if err != nil || string(rawCfg) != "port: 8080\n" {
		t.Errorf("ReadFile(mnt/app.yaml) = (%q, %v)", string(rawCfg), err)
	}
	if err := os.WriteFile(filepath.Join(mntDir, "app.yaml"), []byte("port: 9090\n"), 0o600); err != nil {
		t.Errorf("WriteFile(mnt/app.yaml): %v", err)
	}
	// Cross-share rename returns EXDEV.
	if err := os.Rename(filepath.Join(mntDir, "repo", "main.go"), filepath.Join(mntDir, "hooksrepo", "main.go")); !errors.Is(err, syscall.EXDEV) {
		t.Errorf("cross-share Rename = %v, want EXDEV", err)
	}
}

func TestWorkspaceHubXattrAndGuestIDMapping(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	projDir := filepath.Join(base, "proj")
	dynDir := filepath.Join(base, "dyn")
	cfgFile := filepath.Join(base, "config.yml")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dynDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dynDir, "extra.txt"), []byte("extra\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgFile, []byte("ok: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	const mappedUID = uint32(2000)
	const mappedGID = uint32(2000)

	initial := []HubShareConfig{
		{GuestName: "proj", HostPath: projDir, ReadOnly: false, VCSPolicy: config.VCSMask},
		{GuestName: "config.yml", HostPath: cfgFile, ReadOnly: false, VCSPolicy: config.VCSMask},
	}
	hub, err := NewWorkspaceHubWithOptions(initial, HubOptions{
		HomeReal:    base,
		DataDir:     dataDir,
		MapGuestIDs: true,
		GuestUID:    mappedUID,
		GuestGID:    mappedGID,
	})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithIDMap: %v", err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	// Hub root reports mapped IDs, ENODATA on Getxattr, 0 on Listxattr, and EROFS on Setxattr.
	var hubAttr fuse.AttrOut
	if errno := hub.Getattr(ctx, nil, &hubAttr); errno != 0 {
		t.Fatalf("hub.Getattr = %v", errno)
	}
	if hubAttr.Uid != mappedUID || hubAttr.Gid != mappedGID {
		t.Errorf("hub.Getattr uid:gid = %d:%d, want %d:%d", hubAttr.Uid, hubAttr.Gid, mappedUID, mappedGID)
	}
	if _, errno := hub.Getxattr(ctx, "user.msb.test", nil); errno != unix.ENODATA {
		t.Errorf("hub.Getxattr = %v, want ENODATA", errno)
	}
	if sz, errno := hub.Listxattr(ctx, nil); errno != 0 || sz != 0 {
		t.Errorf("hub.Listxattr = (%d, %v), want (0, 0)", sz, errno)
	}
	if errno := hub.Setxattr(ctx, "user.msb._probe", []byte("1"), 0); errno != syscall.EROFS {
		t.Errorf("hub.Setxattr = %v, want EROFS", errno)
	}

	var eOut fuse.EntryOut
	projIno, errno := hub.Lookup(ctx, "proj", &eOut)
	if errno != 0 {
		t.Fatalf("hub.Lookup(proj) = %v", errno)
	}
	if eOut.Uid != mappedUID || eOut.Gid != mappedGID {
		t.Errorf("hub.Lookup(proj) uid:gid = %d:%d, want %d:%d", eOut.Uid, eOut.Gid, mappedUID, mappedGID)
	}
	cfgIno, errno := hub.Lookup(ctx, "config.yml", &eOut)
	if errno != 0 {
		t.Fatalf("hub.Lookup(config.yml) = %v", errno)
	}
	if eOut.Uid != mappedUID || eOut.Gid != mappedGID {
		t.Errorf("hub.Lookup(config.yml) uid:gid = %d:%d, want %d:%d", eOut.Uid, eOut.Gid, mappedUID, mappedGID)
	}

	// fileShareNode Lookup/Getattr/Statx/Setattr all report mapped IDs and accept mapped UID/GID in Setattr.
	cfgNode := cfgIno.Operations().(*fileShareNode)
	var aOut fuse.AttrOut
	if errno := cfgNode.Getattr(ctx, nil, &aOut); errno != 0 {
		t.Fatalf("fileShareNode.Getattr = %v", errno)
	}
	if aOut.Uid != mappedUID || aOut.Gid != mappedGID {
		t.Errorf("fileShareNode.Getattr uid:gid = %d:%d, want %d:%d", aOut.Uid, aOut.Gid, mappedUID, mappedGID)
	}
	var sxOut fuse.StatxOut
	if errno := cfgNode.Statx(ctx, nil, 0, unix.STATX_BASIC_STATS, &sxOut); errno != 0 {
		t.Fatalf("fileShareNode.Statx = %v", errno)
	}
	if sxOut.Uid != mappedUID || sxOut.Gid != mappedGID {
		t.Errorf("fileShareNode.Statx uid:gid = %d:%d, want %d:%d", sxOut.Uid, sxOut.Gid, mappedUID, mappedGID)
	}
	chownMappedIn := &fuse.SetAttrIn{}
	chownMappedIn.Valid = fuse.FATTR_UID | fuse.FATTR_GID | fuse.FATTR_MODE
	chownMappedIn.Uid = mappedUID
	chownMappedIn.Gid = mappedGID
	chownMappedIn.Mode = 0o600
	if errno := cfgNode.Setattr(ctx, nil, chownMappedIn, &aOut); errno != 0 {
		t.Fatalf("fileShareNode.Setattr(mapped) = %v", errno)
	}
	if aOut.Uid != mappedUID || aOut.Gid != mappedGID {
		t.Errorf("fileShareNode.Setattr uid:gid = %d:%d, want %d:%d", aOut.Uid, aOut.Gid, mappedUID, mappedGID)
	}
	chownBadIn := &fuse.SetAttrIn{}
	chownBadIn.Valid = fuse.FATTR_UID
	chownBadIn.Uid = 9999
	if errno := cfgNode.Setattr(ctx, nil, chownBadIn, &aOut); errno != syscall.EPERM {
		t.Errorf("fileShareNode.Setattr(9999) = %v, want EPERM", errno)
	}

	// Directory FilteredNode and safeFile operations report mapped IDs across Lookup, Create, Mkdir, Symlink, Statx, Setattr.
	projRoot := projIno.Operations().(*filteredNode)

	if _, errno := projRoot.Lookup(ctx, "main.go", &eOut); errno != 0 {
		t.Fatalf("projRoot.Lookup(main.go) = %v", errno)
	}
	if eOut.Uid != mappedUID || eOut.Gid != mappedGID {
		t.Errorf("projRoot.Lookup uid:gid = %d:%d, want %d:%d", eOut.Uid, eOut.Gid, mappedUID, mappedGID)
	}
	if _, errno := projRoot.Mkdir(ctx, "sub", 0o755, &eOut); errno != 0 {
		t.Fatalf("projRoot.Mkdir = %v", errno)
	}
	if eOut.Uid != mappedUID || eOut.Gid != mappedGID {
		t.Errorf("projRoot.Mkdir uid:gid = %d:%d, want %d:%d", eOut.Uid, eOut.Gid, mappedUID, mappedGID)
	}
	if _, errno := projRoot.Symlink(ctx, "main.go", "main-link.go", &eOut); errno != 0 {
		t.Fatalf("projRoot.Symlink = %v", errno)
	}
	if eOut.Uid != mappedUID || eOut.Gid != mappedGID {
		t.Errorf("projRoot.Symlink uid:gid = %d:%d, want %d:%d", eOut.Uid, eOut.Gid, mappedUID, mappedGID)
	}
	_, createdFH, _, errno := projRoot.Create(ctx, "created.txt", syscall.O_RDWR, 0o644, &eOut)
	if errno != 0 {
		t.Fatalf("projRoot.Create = %v", errno)
	}
	if eOut.Uid != mappedUID || eOut.Gid != mappedGID {
		t.Errorf("projRoot.Create uid:gid = %d:%d, want %d:%d", eOut.Uid, eOut.Gid, mappedUID, mappedGID)
	}
	sf := createdFH.(*safeFile)
	if errno := sf.Getattr(ctx, &aOut); errno != 0 {
		t.Fatalf("safeFile.Getattr = %v", errno)
	}
	if aOut.Uid != mappedUID || aOut.Gid != mappedGID {
		t.Errorf("safeFile.Getattr uid:gid = %d:%d, want %d:%d", aOut.Uid, aOut.Gid, mappedUID, mappedGID)
	}
	if errno := sf.Setattr(ctx, chownMappedIn, &aOut); errno != 0 {
		t.Fatalf("safeFile.Setattr(mapped) = %v", errno)
	}
	if aOut.Uid != mappedUID || aOut.Gid != mappedGID {
		t.Errorf("safeFile.Setattr uid:gid = %d:%d, want %d:%d", aOut.Uid, aOut.Gid, mappedUID, mappedGID)
	}
	if errno := sf.Setattr(ctx, chownBadIn, &aOut); errno != syscall.EPERM {
		t.Errorf("safeFile.Setattr(9999) = %v, want EPERM", errno)
	}
	mustRelease(t, ctx, sf)

	if errno := projRoot.Statx(ctx, nil, 0, unix.STATX_BASIC_STATS, &sxOut); errno != 0 {
		t.Fatalf("projRoot.Statx = %v", errno)
	}
	if sxOut.Uid != mappedUID || sxOut.Gid != mappedGID {
		t.Errorf("projRoot.Statx uid:gid = %d:%d, want %d:%d", sxOut.Uid, sxOut.Gid, mappedUID, mappedGID)
	}

	// Dynamically added share inherits mapped IDs.
	sockPath := filepath.Join(base, "filter", "ws.sock")
	ln, err := ServeControlSocket(sockPath, hub)
	if err != nil {
		t.Fatalf("ServeControlSocket: %v", err)
	}
	defer closeIgnoreErr(ln)
	if _, err := AddHubShare(sockPath, HubShareConfig{
		GuestName: "dyn",
		HostPath:  dynDir,
		ReadOnly:  true,
		VCSPolicy: config.VCSMask,
	}); err != nil {
		t.Fatalf("AddHubShare(dyn): %v", err)
	}
	if _, errno := hub.Lookup(ctx, "dyn", &eOut); errno != 0 {
		t.Fatalf("hub.Lookup(dyn) = %v", errno)
	}
	if eOut.Uid != mappedUID || eOut.Gid != mappedGID {
		t.Errorf("hub.Lookup(dyn) uid:gid = %d:%d, want %d:%d", eOut.Uid, eOut.Gid, mappedUID, mappedGID)
	}
}

func TestDetachedSubprocessPipeHelper(t *testing.T) {
	if os.Getenv("AGBOX_TEST_DETACHED_HELPER") != "1" {
		return
	}
	hangScript := os.Getenv("AGBOX_TEST_HANG_SCRIPT")
	baseDir := os.Getenv("AGBOX_TEST_BASE_DIR")
	mode := os.Getenv("AGBOX_TEST_MODE")
	if mode == "hub" {
		_, err := StartHubSubprocessWithOptions(
			hangScript,
			filepath.Join(baseDir, "ws"),
			filepath.Join(baseDir, "ws.sock"),
			filepath.Join(baseDir, "ws.pid"),
			nil,
			HubOptions{HomeReal: baseDir, DataDir: filepath.Join(baseDir, "data")},
			false,
		)
		if err == nil {
			t.Fatal("expected StartHubSubprocessWithOptions timeout error from hang script")
		}
		return
	}
	_, err := StartSubprocess(
		hangScript,
		baseDir,
		filepath.Join(baseDir, "m0"),
		filepath.Join(baseDir, "m0.pid"),
		false,
	)
	if err == nil {
		t.Fatal("expected StartSubprocess timeout error from hang script")
	}
}

func TestStartHubAndFilterSubprocessDoNotLeakCallerStderrPipe(t *testing.T) {
	base := t.TempDir()
	srcDir := filepath.Join(base, "src")
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Failing daemon stderr is captured in a 0600 .err file and returned in the error.
	failScript := filepath.Join(base, "fail-daemon.sh")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho \"daemon boot failure detail\" >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	m0Pid := filepath.Join(base, "m0.pid")
	if _, err := StartSubprocess(failScript, srcDir, filepath.Join(base, "m0"), m0Pid, true); err == nil || !strings.Contains(err.Error(), "daemon boot failure detail") {
		t.Fatalf("StartSubprocess error = %v, want daemon boot failure detail", err)
	}
	if info, err := os.Stat(filepath.Join(base, "m0.err")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("m0.err stat = %+v, %v, want mode 0600", info, err)
	}

	wsPid := filepath.Join(base, "ws.pid")
	if _, err := StartHubSubprocessWithOptions(failScript, filepath.Join(base, "ws"), filepath.Join(base, "ws.sock"), wsPid, nil, HubOptions{HomeReal: base, DataDir: dataDir}, false); err == nil || !strings.Contains(err.Error(), "daemon boot failure detail") {
		t.Fatalf("StartHubSubprocessWithOptions error = %v, want daemon boot failure detail", err)
	}
	if info, err := os.Stat(filepath.Join(base, "ws.err")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ws.err stat = %+v, %v, want mode 0600", info, err)
	}

	// 2. Symlinked .err path is rejected fail-closed before launching the subprocess.
	symPid := filepath.Join(base, "sym.pid")
	symErr := filepath.Join(base, "sym.err")
	if err := os.Symlink(filepath.Join(base, "outside"), symErr); err != nil {
		t.Fatal(err)
	}
	if _, err := StartSubprocess(failScript, srcDir, filepath.Join(base, "msym"), symPid, true); err == nil || !strings.Contains(err.Error(), "refusing non-regular daemon stderr log path") {
		t.Fatalf("StartSubprocess symlink .err = %v, want symlink rejection", err)
	}
	if _, err := StartHubSubprocessWithOptions(failScript, filepath.Join(base, "wssym"), filepath.Join(base, "wssym.sock"), symPid, nil, HubOptions{HomeReal: base, DataDir: dataDir}, false); err == nil || !strings.Contains(err.Error(), "refusing non-regular daemon stderr log path") {
		t.Fatalf("StartHubSubprocessWithOptions symlink .err = %v, want symlink rejection", err)
	}

	// 3. Detached daemons that stay alive do not hold the parent's stdout/stderr pipes open.
	hangScript := filepath.Join(base, "hang-daemon.sh")
	if err := os.WriteFile(hangScript, []byte("#!/bin/sh\ntrap '' TERM\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"hub", "filter"} {
		subBase := filepath.Join(base, "pipe-"+mode)
		if err := os.MkdirAll(subBase, 0o700); err != nil {
			t.Fatal(err)
		}
		pidFile := filepath.Join(subBase, "m0.pid")
		if mode == "hub" {
			pidFile = filepath.Join(subBase, "ws.pid")
		}
		t.Cleanup(func() {
			raw, rErr := os.ReadFile(pidFile)
			if rErr != nil {
				return
			}
			pid, pErr := strconv.Atoi(strings.TrimSpace(string(raw)))
			if pErr != nil || pid <= 0 {
				return
			}
			// Cleanup ignores kill errors when the helper process already exited.
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			// Cleanup ignores kill errors when the helper process already exited.
			_ = syscall.Kill(pid, syscall.SIGKILL)
			deadline := time.Now().Add(500 * time.Millisecond)
			for time.Now().Before(deadline) {
				if syscall.Kill(pid, 0) != nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
		})

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestDetachedSubprocessPipeHelper$")
		cmd.Env = append(os.Environ(),
			"AGBOX_TEST_DETACHED_HELPER=1",
			"AGBOX_TEST_HANG_SCRIPT="+hangScript,
			"AGBOX_TEST_BASE_DIR="+subBase,
			"AGBOX_TEST_MODE="+mode,
		)
		out, runErr := cmd.CombinedOutput()
		cancel()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("%s CombinedOutput hung because detached child inherited stdout/stderr pipe", mode)
		}
		if runErr != nil {
			t.Fatalf("%s helper failed: %v\n%s", mode, runErr, string(out))
		}
		if !strings.Contains(string(out), "PASS") {
			t.Fatalf("%s helper unexpected output:\n%s", mode, string(out))
		}
	}
}

// TestVCSPolicyDowngrade verifies scoped writable handle blocking and revocation during VCS policy downgrades.
func TestVCSPolicyDowngrade(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	repoDir := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "config"), []byte("repo_config\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "hooks", "pre-commit"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	initial := []HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllowHooks},
	}
	hub, err := NewWorkspaceHubWithOptions(initial, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	sockPath := filepath.Join(base, "ws.sock")
	ln, err := listenVerifiedUnixSocket(sockPath, hub)
	if err != nil {
		t.Fatalf("listenVerifiedUnixSocket: %v", err)
	}
	defer closeIgnoreErr(ln)

	slot := hub.slots["repo"]
	repoRoot := buildRootFilteredNode(slot.root, slot)
	fs.NewNodeFS(repoRoot, &fs.Options{})

	var eOut fuse.EntryOut
	mainIno, errNo := repoRoot.Lookup(ctx, "main.go", &eOut)
	if errNo != 0 {
		t.Fatalf("repoRoot.Lookup(main.go): %v", errNo)
	}
	repoRoot.AddChild("main.go", mainIno, true)
	mainNode := mainIno.Operations().(*filteredNode)

	mainFH, _, errNo := mainNode.Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatalf("mainNode.Open(O_RDWR): %v", errNo)
	}
	mainSF := mainFH.(*safeFile)
	defer releaseIgnoreErr(ctx, mainSF)

	if _, wErr := mainSF.Write(ctx, []byte("// initial edit\n"), 0); wErr != 0 {
		t.Fatalf("mainSF.Write initial failed: %v", wErr)
	}

	vcsAllow := config.VCSAllow
	vcsHooks := config.VCSAllowHooks
	vcsMask := config.VCSMask

	// Verify (b): open writable handle on normal non-VCS file does not block downgrade without force.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, false); err != nil {
		t.Fatalf("expected SetHubShare to succeed when only non-VCS writable file is open, got: %v", err)
	}
	if _, wErr := mainSF.Write(ctx, []byte("// edit after vcsAllow downgrade\n"), 0); wErr != 0 {
		t.Fatalf("mainSF.Write after downgrade failed: %v", wErr)
	}

	// Reset policy to VCSAllowHooks to test hook handle blocking and revocation.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsHooks, true); err != nil {
		t.Fatalf("SetHubShare back to VCSAllowHooks failed: %v", err)
	}

	gitIno, errNo := repoRoot.Lookup(ctx, ".git", &eOut)
	if errNo != 0 {
		t.Fatalf("repoRoot.Lookup(.git): %v", errNo)
	}
	repoRoot.AddChild(".git", gitIno, true)
	gitNode := gitIno.Operations().(*filteredNode)

	hooksIno, errNo := gitNode.Lookup(ctx, "hooks", &eOut)
	if errNo != 0 {
		t.Fatalf("gitNode.Lookup(hooks): %v", errNo)
	}
	gitNode.AddChild("hooks", hooksIno, true)
	hooksNode := hooksIno.Operations().(*filteredNode)

	preCommitIno, errNo := hooksNode.Lookup(ctx, "pre-commit", &eOut)
	if errNo != 0 {
		t.Fatalf("hooksNode.Lookup(pre-commit): %v", errNo)
	}
	hooksNode.AddChild("pre-commit", preCommitIno, true)
	preCommitNode := preCommitIno.Operations().(*filteredNode)

	hookFH, _, errNo := preCommitNode.Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatalf("preCommitNode.Open(O_RDWR): %v", errNo)
	}
	hookSF := hookFH.(*safeFile)

	// Verify (a): open writable hook handle blocks downgrade VCSAllowHooks -> VCSAllow without force.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, false); err == nil || !strings.Contains(err.Error(), "open writable") {
		t.Fatalf("expected SetHubShare to fail on open writable hook handle, got: %v", err)
	}

	// Verify (a): downgrade with force succeeds and revokes hook handle with EROFS.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, true); err != nil {
		t.Fatalf("SetHubShare with force failed: %v", err)
	}
	if _, wErr := hookSF.Write(ctx, []byte("hook update"), 0); wErr != syscall.EROFS {
		t.Errorf("hookSF.Write after downgrade = %v, want EROFS", wErr)
	}
	releaseIgnoreErr(ctx, hookSF)

	// Verify (b): main.go stays open and writable across VCSAllowHooks -> VCSAllow downgrade.
	if _, wErr := mainSF.Write(ctx, []byte("// edit after hook revocation\n"), 0); wErr != 0 {
		t.Fatalf("mainSF.Write after hook revocation failed: %v", wErr)
	}

	// Policy is now VCSAllow. .git/config is write-protected, whereas .git/HEAD is writable VCS metadata.
	gitIno, errNo = repoRoot.Lookup(ctx, ".git", &eOut)
	if errNo != 0 {
		t.Fatalf("repoRoot.Lookup(.git): %v", errNo)
	}
	repoRoot.AddChild(".git", gitIno, true)
	gitNode = gitIno.Operations().(*filteredNode)

	cfgIno, errNo := gitNode.Lookup(ctx, "config", &eOut)
	if errNo != 0 {
		t.Fatalf("gitNode.Lookup(config): %v", errNo)
	}
	gitNode.AddChild("config", cfgIno, true)
	cfgNode := cfgIno.Operations().(*filteredNode)

	if _, _, cfgWErr := cfgNode.Open(ctx, syscall.O_RDWR); cfgWErr != syscall.EPERM {
		t.Fatalf("cfgNode.Open(O_RDWR) under VCSAllow = %v, want EPERM", cfgWErr)
	}

	headIno, errNo := gitNode.Lookup(ctx, "HEAD", &eOut)
	if errNo != 0 {
		t.Fatalf("gitNode.Lookup(HEAD): %v", errNo)
	}
	gitNode.AddChild("HEAD", headIno, true)
	headNode := headIno.Operations().(*filteredNode)

	headW_FH, _, errNo := headNode.Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatalf("headNode.Open(O_RDWR): %v", errNo)
	}
	headW_SF := headW_FH.(*safeFile)

	roFH, _, errNo := cfgNode.Open(ctx, syscall.O_RDONLY)
	if errNo != 0 {
		t.Fatalf("cfgNode.Open(O_RDONLY): %v", errNo)
	}
	roSF := roFH.(*safeFile)
	readBuf := make([]byte, 64)
	res, rErr := roSF.Read(ctx, readBuf, 0)
	if rErr != 0 || res.Size() == 0 {
		t.Fatalf("roSF.Read before downgrade failed: %v", rErr)
	}

	dirFH, _, odErrno := gitNode.OpendirHandle(ctx, 0)
	if odErrno != 0 {
		t.Fatalf("gitNode.OpendirHandle: %v", odErrno)
	}
	gitDir := dirFH.(*filteredDir)
	de, dErr := gitDir.Readdirent(ctx)
	if dErr != 0 || de == nil {
		t.Fatalf("gitDir.Readdirent before downgrade failed: %v", dErr)
	}

	// Verify (a): open writable handle on .git/HEAD blocks downgrade VCSAllow -> VCSMask without force.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, false); err == nil || !strings.Contains(err.Error(), "open writable") {
		t.Fatalf("expected SetHubShare to fail on open writable VCS handle, got: %v", err)
	}

	// Verify (a): downgrade with force succeeds and revokes VCS handles with ESTALE.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, true); err != nil {
		t.Fatalf("SetHubShare to VCSMask with force failed: %v", err)
	}
	if _, wErr := headW_SF.Write(ctx, []byte("blocked"), 0); wErr != syscall.ESTALE {
		t.Errorf("headW_SF.Write after downgrade = %v, want ESTALE", wErr)
	}
	releaseIgnoreErr(ctx, headW_SF)

	if _, rErrAfter := roSF.Read(ctx, readBuf, 0); rErrAfter != syscall.ESTALE {
		t.Errorf("roSF.Read after downgrade = %v, want ESTALE", rErrAfter)
	}
	releaseIgnoreErr(ctx, roSF)

	if _, dErrAfter := gitDir.Readdirent(ctx); dErrAfter != syscall.ESTALE {
		t.Errorf("gitDir.Readdirent after downgrade = %v, want ESTALE", dErrAfter)
	}
	if sErrAfter := gitDir.Seekdir(ctx, 0); sErrAfter != syscall.ESTALE {
		t.Errorf("gitDir.Seekdir after downgrade = %v, want ESTALE", sErrAfter)
	}
	gitDir.Releasedir(ctx, 0)

	// Verify (b): main.go stays open and writable across VCSAllow -> VCSMask downgrade.
	if _, wErr := mainSF.Write(ctx, []byte("// edit after vcsMask downgrade\n"), 0); wErr != 0 {
		t.Fatalf("mainSF.Write after vcsMask downgrade failed: %v", wErr)
	}
}

// TestFileShareNodeOperations verifies single file share operations and access controls.
func TestFileShareNodeOperations(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	filePath := filepath.Join(base, "doc.txt")
	if err := os.WriteFile(filePath, []byte("content\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	initial := []HubShareConfig{
		{GuestName: "doc.txt", HostPath: filePath, ReadOnly: true, VCSPolicy: config.VCSMask},
	}
	hub, err := NewWorkspaceHubWithOptions(initial, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	slot := hub.slots["doc.txt"]
	node := &fileShareNode{slot: slot}

	var sOut fuse.StatfsOut
	if errNo := node.Statfs(ctx, &sOut); errNo != 0 {
		t.Errorf("node.Statfs = %v, want 0", errNo)
	}

	fh, _, errNo := node.Open(ctx, syscall.O_RDONLY)
	if errNo != 0 {
		t.Fatalf("node.Open(O_RDONLY) = %v, want 0", errNo)
	}
	mustRelease(t, ctx, fh.(fs.FileReleaser))

	if _, _, errNo := node.Open(ctx, syscall.O_RDWR); errNo != syscall.EROFS {
		t.Errorf("node.Open(O_RDWR) on read-only share = %v, want EROFS", errNo)
	}

	var aOut fuse.AttrOut
	if errNo := node.Getattr(ctx, nil, &aOut); errNo != 0 {
		t.Errorf("node.Getattr = %v, want 0", errNo)
	}
	if aOut.Size != 8 {
		t.Errorf("node.Getattr size = %d, want 8", aOut.Size)
	}

	var sxOut fuse.StatxOut
	if errNo := node.Statx(ctx, nil, 0, unix.STATX_ALL, &sxOut); errNo != 0 {
		t.Errorf("node.Statx = %v, want 0", errNo)
	}
	if sxOut.Size != 8 {
		t.Errorf("node.Statx size = %d, want 8", sxOut.Size)
	}

	var setIn fuse.SetAttrIn
	setIn.Valid = fuse.FATTR_SIZE
	setIn.Size = 4
	var setOut fuse.AttrOut
	if errNo := node.Setattr(ctx, nil, &setIn, &setOut); errNo != syscall.EROFS {
		t.Errorf("node.Setattr on read-only = %v, want EROFS", errNo)
	}

	if _, errNo := node.Getxattr(ctx, "security.selinux", nil); errNo != unix.ENODATA {
		t.Errorf("node.Getxattr(security) = %v, want ENODATA", errNo)
	}
	if errNo := node.Setxattr(ctx, "user.test", []byte("val"), 0); errNo != syscall.EROFS {
		t.Errorf("node.Setxattr on read-only = %v, want EROFS", errNo)
	}
	if errNo := node.Removexattr(ctx, "user.test"); errNo != syscall.EROFS {
		t.Errorf("node.Removexattr on read-only = %v, want EROFS", errNo)
	}

	var dest [256]byte
	if _, lErr := node.Listxattr(ctx, dest[:]); lErr != 0 && lErr != syscall.EOPNOTSUPP && lErr != unix.ENOTSUP {
		t.Errorf("node.Listxattr = %v, want 0 or EOPNOTSUPP", lErr)
	}

	// Verify fileShareNode.Getattr and Statx dispatch through an open safeFile handle.
	fhAttr, _, oAttrErr := node.Open(ctx, syscall.O_RDONLY)
	if oAttrErr != 0 {
		t.Fatalf("node.Open(O_RDONLY) for handle stat: %v", oAttrErr)
	}
	sfAttr := fhAttr.(*safeFile)
	var hAttrOut fuse.AttrOut
	if gErr := node.Getattr(ctx, sfAttr, &hAttrOut); gErr != 0 {
		t.Errorf("node.Getattr(non-nil handle) = %v, want 0", gErr)
	}
	if hAttrOut.Mode&0o222 != 0 {
		t.Errorf("node.Getattr(non-nil handle) on read-only share kept write bits: %o", hAttrOut.Mode)
	}
	var hStatxOut fuse.StatxOut
	if sxErr := node.Statx(ctx, sfAttr, 0, unix.STATX_BASIC_STATS, &hStatxOut); sxErr != 0 {
		t.Errorf("node.Statx(non-nil handle) = %v, want 0", sxErr)
	}
	if hStatxOut.Mode&0o222 != 0 {
		t.Errorf("node.Statx(non-nil handle) on read-only share kept write bits: %o", hStatxOut.Mode)
	}
	mustRelease(t, ctx, sfAttr)

	slot.setReadOnly(false)
	if errNo := node.Setattr(ctx, nil, &setIn, &setOut); errNo != 0 {
		t.Errorf("node.Setattr on writable = %v, want 0", errNo)
	}
	if errNo := node.Setxattr(ctx, "security.selinux", []byte("1"), 0); errNo != syscall.EPERM {
		t.Errorf("node.Setxattr(security) = %v, want EPERM", errNo)
	}
	if errNo := node.Removexattr(ctx, "security.selinux"); errNo != syscall.EPERM {
		t.Errorf("node.Removexattr(security) = %v, want EPERM", errNo)
	}

	userAttr := "user.comment"
	userVal := []byte("test value")
	setxErr := node.Setxattr(ctx, userAttr, userVal, 0)
	if setxErr == 0 {
		var xDest [64]byte
		nRead, gErr := node.Getxattr(ctx, userAttr, xDest[:])
		if gErr != 0 || string(xDest[:nRead]) != string(userVal) {
			t.Errorf("node.Getxattr = %v, got %q, want %q", gErr, string(xDest[:nRead]), userVal)
		}
		var lDest [256]byte
		lSz, lErr := node.Listxattr(ctx, lDest[:])
		if lErr != 0 || !strings.Contains(string(lDest[:lSz]), userAttr) {
			t.Errorf("node.Listxattr = %v, got %q", lErr, string(lDest[:lSz]))
		}
		if rmErr := node.Removexattr(ctx, userAttr); rmErr != 0 {
			t.Errorf("node.Removexattr = %v, want 0", rmErr)
		}
	} else if setxErr != syscall.EOPNOTSUPP && setxErr != unix.ENOTSUP {
		t.Errorf("node.Setxattr user attribute failed: %v", setxErr)
	}
	slot.setReadOnly(true)

	sockPath := filepath.Join(base, "ws.sock")
	ln, err := listenVerifiedUnixSocket(sockPath, hub)
	if err != nil {
		t.Fatalf("listenVerifiedUnixSocket: %v", err)
	}
	defer closeIgnoreErr(ln)

	if err := os.Remove(filePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filePath, 0o755); err != nil {
		t.Fatal(err)
	}

	roFalse := false
	if _, err := SetHubShare(sockPath, "doc.txt", &roFalse, nil, false); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("expected SetHubShare to reject non-regular file, got %v", err)
	}

	// Verify ESTALE on revoked file share node operations.
	slot.revokeAll(syscall.ESTALE)
	if errNo := node.Getattr(ctx, nil, &aOut); errNo != syscall.ESTALE {
		t.Errorf("node.Getattr after revoke = %v, want ESTALE", errNo)
	}
	if errNo := node.Statx(ctx, nil, 0, unix.STATX_ALL, &sxOut); errNo != syscall.ESTALE {
		t.Errorf("node.Statx after revoke = %v, want ESTALE", errNo)
	}
	if errNo := node.Setattr(ctx, nil, &setIn, &setOut); errNo != syscall.ESTALE {
		t.Errorf("node.Setattr after revoke = %v, want ESTALE", errNo)
	}
	if _, _, errNo := node.Open(ctx, syscall.O_RDONLY); errNo != syscall.ESTALE {
		t.Errorf("node.Open after revoke = %v, want ESTALE", errNo)
	}
	if errNo := node.Statfs(ctx, &sOut); errNo != syscall.ESTALE {
		t.Errorf("node.Statfs after revoke = %v, want ESTALE", errNo)
	}
	if _, errNo := node.Getxattr(ctx, "user.test", nil); errNo != syscall.ESTALE {
		t.Errorf("node.Getxattr after revoke = %v, want ESTALE", errNo)
	}
	if _, errNo := node.Listxattr(ctx, dest[:]); errNo != syscall.ESTALE {
		t.Errorf("node.Listxattr after revoke = %v, want ESTALE", errNo)
	}
	if errNo := node.Setxattr(ctx, "user.test", []byte("val"), 0); errNo != syscall.ESTALE {
		t.Errorf("node.Setxattr after revoke = %v, want ESTALE", errNo)
	}
	if errNo := node.Removexattr(ctx, "user.test"); errNo != syscall.ESTALE {
		t.Errorf("node.Removexattr after revoke = %v, want ESTALE", errNo)
	}
}

// TestFilteredNodeTmpfileCopyFileRangeStatfs verifies Tmpfile, CopyFileRange, and Statfs on FilteredNode.
func TestFilteredNodeTmpfileCopyFileRangeStatfs(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)

	hidden := buildHiddenSet(defaultHiddenEntries())
	slot := newShareSlot(1, "test", srcDir, false, "", root.root, hidden, false, config.VCSMask)
	root.slot = slot

	var sOut fuse.StatfsOut
	if errNo := root.Statfs(ctx, &sOut); errNo != 0 {
		t.Errorf("root.Statfs = %v, want 0", errNo)
	}

	root.slot.setReadOnly(true)
	var eOut fuse.EntryOut
	if _, _, _, errNo := root.Tmpfile(ctx, syscall.O_RDWR, 0o600, &eOut); errNo != syscall.EROFS {
		t.Errorf("root.Tmpfile on read-only = %v, want EROFS", errNo)
	}
	root.slot.setReadOnly(false)

	file1 := filepath.Join(srcDir, "source.txt")
	file2 := filepath.Join(srcDir, "dest.txt")
	if err := os.WriteFile(file1, []byte("copy-data-here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file2, []byte("old-data-overwritten\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srcIno, errNo := root.Lookup(ctx, "source.txt", &eOut)
	if errNo != 0 {
		t.Fatalf("Lookup source.txt: %v", errNo)
	}
	root.AddChild("source.txt", srcIno, true)

	dstIno, errNo := root.Lookup(ctx, "dest.txt", &eOut)
	if errNo != 0 {
		t.Fatalf("Lookup dest.txt: %v", errNo)
	}
	root.AddChild("dest.txt", dstIno, true)

	srcNode := srcIno.Operations().(*filteredNode)
	dstNode := dstIno.Operations().(*filteredNode)
	srcNode.slot = slot
	dstNode.slot = slot

	srcFH, _, errNo := srcNode.Open(ctx, syscall.O_RDONLY)
	if errNo != 0 {
		t.Fatalf("Open source.txt: %v", errNo)
	}
	defer releaseIgnoreErr(ctx, srcFH.(fs.FileReleaser))

	dstFH, _, errNo := dstNode.Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatalf("Open dest.txt: %v", errNo)
	}
	defer releaseIgnoreErr(ctx, dstFH.(fs.FileReleaser))

	// Happy path: copy 9 bytes from source.txt into dest.txt at offset 0.
	copied, cErr := root.CopyFileRange(ctx, srcFH, 0, dstIno, dstFH, 0, 9, 0)
	if cErr != 0 || copied != 9 {
		t.Fatalf("CopyFileRange happy path = (%d, %v), want (9, 0)", copied, cErr)
	}
	gotDst, err := os.ReadFile(file2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(gotDst), "copy-data") {
		t.Errorf("dest.txt after CopyFileRange = %q, want prefix %q", string(gotDst), "copy-data")
	}

	// Same-file CopyFileRange (sfIn == sfOut) on non-overlapping offsets.
	sameCopied, sameErr := root.CopyFileRange(ctx, dstFH, 0, dstIno, dstFH, 10, 4, 0)
	if sameErr != 0 || sameCopied != 4 {
		t.Errorf("CopyFileRange same file = (%d, %v), want (4, 0)", sameCopied, sameErr)
	}

	// Non-safeFile handles return ENOTSUP, invalid offsets return EINVAL, and read-only destination handle returns EBADF.
	if _, e := root.CopyFileRange(ctx, struct{}{}, 0, dstIno, dstFH, 0, 4, 0); e != unix.ENOTSUP {
		t.Errorf("CopyFileRange invalid src handle = %v, want ENOTSUP", e)
	}
	if _, e := root.CopyFileRange(ctx, srcFH, 0, dstIno, struct{}{}, 0, 4, 0); e != unix.ENOTSUP {
		t.Errorf("CopyFileRange invalid dst handle = %v, want ENOTSUP", e)
	}
	if _, e := root.CopyFileRange(ctx, srcFH, uint64(math.MaxInt64)+1, dstIno, dstFH, 0, 4, 0); e != syscall.EINVAL {
		t.Errorf("CopyFileRange overflow offIn = %v, want EINVAL", e)
	}
	if _, e := root.CopyFileRange(ctx, srcFH, 0, srcIno, srcFH, 0, 4, 0); e != syscall.EBADF {
		t.Errorf("CopyFileRange read-only destination handle = %v, want EBADF", e)
	}

	// Unlinked open handle destination succeeds without failing on path lookup.
	unlinkedPath := filepath.Join(srcDir, "unlinked_dst.txt")
	if err := os.WriteFile(unlinkedPath, []byte("xxxxxxxxx"), 0o644); err != nil {
		t.Fatal(err)
	}
	ulIno, ulErr := root.Lookup(ctx, "unlinked_dst.txt", &eOut)
	if ulErr != 0 {
		t.Fatalf("Lookup unlinked_dst.txt: %v", ulErr)
	}
	root.AddChild("unlinked_dst.txt", ulIno, true)
	ulNode := ulIno.Operations().(*filteredNode)
	ulFH, _, ulOpenErr := ulNode.Open(ctx, syscall.O_RDWR)
	if ulOpenErr != 0 {
		t.Fatalf("Open unlinked_dst.txt: %v", ulOpenErr)
	}
	defer releaseIgnoreErr(ctx, ulFH.(fs.FileReleaser))
	if uErr := root.Unlink(ctx, "unlinked_dst.txt"); uErr != 0 {
		t.Fatalf("Unlink unlinked_dst.txt: %v", uErr)
	}
	root.RmChild("unlinked_dst.txt")
	if nUl, cUlErr := root.CopyFileRange(ctx, srcFH, 0, ulIno, ulFH, 0, 9, 0); cUlErr != 0 || nUl != 9 {
		t.Errorf("CopyFileRange to unlinked handle = (%d, %v), want (9, 0)", nUl, cUlErr)
	}
	ulBuf := make([]byte, 9)
	if res, rErr := ulFH.(*safeFile).Read(ctx, ulBuf, 0); rErr != 0 {
		t.Errorf("Read unlinked handle after CopyFileRange: %v", rErr)
	} else {
		got, st := res.Bytes(ulBuf)
		if st != fuse.OK {
			t.Fatalf("read result Bytes failed: %v", st)
		}
		if string(got) != "copy-data" {
			t.Errorf("unlinked handle content = %q, want %q", string(got), "copy-data")
		}
	}

	// O_TMPFILE destination succeeds when supported by the host filesystem.
	tmpIno, tmpFH, _, tmpErr := root.Tmpfile(ctx, syscall.O_RDWR, 0o600, &eOut)
	if tmpErr == 0 {
		defer releaseIgnoreErr(ctx, tmpFH.(fs.FileReleaser))
		if nTmp, cTmpErr := root.CopyFileRange(ctx, srcFH, 0, tmpIno, tmpFH, 0, 9, 0); cTmpErr != 0 || nTmp != 9 {
			t.Errorf("CopyFileRange to O_TMPFILE handle = (%d, %v), want (9, 0)", nTmp, cTmpErr)
		}
	} else if tmpErr != syscall.EOPNOTSUPP && tmpErr != syscall.EISDIR {
		t.Errorf("Tmpfile failed unexpectedly: %v", tmpErr)
	}

	// Single-file share destination enforces Nlink == 1 on CopyFileRange.
	singleBase, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	singleDataDir := filepath.Join(singleBase, "data")
	if err := os.MkdirAll(singleDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	singlePath := filepath.Join(singleBase, "solo.txt")
	if err := os.WriteFile(singlePath, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	singleHub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "solo.txt", HostPath: singlePath, ReadOnly: false, VCSPolicy: config.VCSMask},
	}, HubOptions{HomeReal: singleBase, DataDir: singleDataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer singleHub.CloseAll()
	singleNode := &fileShareNode{slot: singleHub.slots["solo.txt"]}
	singleFH, _, sOpenErr := singleNode.Open(ctx, syscall.O_RDWR)
	if sOpenErr != 0 {
		t.Fatalf("singleNode.Open(O_RDWR): %v", sOpenErr)
	}
	defer releaseIgnoreErr(ctx, singleFH.(fs.FileReleaser))

	if nSingle, cSingleErr := root.CopyFileRange(ctx, srcFH, 0, nil, singleFH, 0, 4, 0); cSingleErr != 0 || nSingle != 4 {
		t.Errorf("CopyFileRange to single-file share (Nlink=1) = (%d, %v), want (4, 0)", nSingle, cSingleErr)
	}
	singleHardPeer := filepath.Join(singleBase, "solo-peer.txt")
	if err := os.Link(singlePath, singleHardPeer); err != nil {
		t.Fatal(err)
	}
	if _, cHardErr := root.CopyFileRange(ctx, srcFH, 0, nil, singleFH, 0, 4, 0); cHardErr != syscall.EPERM {
		t.Errorf("CopyFileRange to single-file share (Nlink=2) = %v, want EPERM", cHardErr)
	}
	if err := os.Remove(singleHardPeer); err != nil {
		t.Fatal(err)
	}

	dstNode.slot.setReadOnly(true)
	if _, cErr := root.CopyFileRange(ctx, srcFH, 0, dstIno, dstFH, 0, 8, 0); cErr != syscall.EROFS {
		t.Errorf("CopyFileRange to read-only target = %v, want EROFS", cErr)
	}
	dstNode.slot.setReadOnly(false)

	sfDst := dstFH.(*safeFile)
	sfDst.revoke(syscall.EROFS)
	if _, cErr := root.CopyFileRange(ctx, srcFH, 0, dstIno, dstFH, 0, 8, 0); cErr != syscall.EROFS {
		t.Errorf("CopyFileRange with revoked target = %v, want EROFS", cErr)
	}
}

// TestWorkspaceHubRootMutationsAndReaddir verifies that the hub root rejects mutations and Readdir returns valid inodes.
func TestWorkspaceHubRootMutationsAndReaddir(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	dir1 := filepath.Join(base, "share1")
	dir2 := filepath.Join(base, "share2")
	if err := os.MkdirAll(dir1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir2, 0o755); err != nil {
		t.Fatal(err)
	}

	initial := []HubShareConfig{
		{GuestName: "share1", HostPath: dir1, ReadOnly: true, VCSPolicy: config.VCSMask},
		{GuestName: "share2", HostPath: dir2, ReadOnly: false, VCSPolicy: config.VCSAllow},
	}
	hub, err := NewWorkspaceHubWithOptions(initial, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()

	var eOut fuse.EntryOut
	var aOut fuse.AttrOut

	if _, errNo := hub.Mknod(ctx, "dev", syscall.S_IFCHR|0o600, 0, &eOut); errNo != syscall.EROFS {
		t.Errorf("hub.Mknod = %v, want EROFS", errNo)
	}
	if _, errNo := hub.Symlink(ctx, "target", "link", &eOut); errNo != syscall.EROFS {
		t.Errorf("hub.Symlink = %v, want EROFS", errNo)
	}
	if _, errNo := hub.Link(ctx, hub, "link2", &eOut); errNo != syscall.EROFS {
		t.Errorf("hub.Link = %v, want EROFS", errNo)
	}
	if errNo := hub.Unlink(ctx, "share1"); errNo != syscall.EROFS {
		t.Errorf("hub.Unlink = %v, want EROFS", errNo)
	}
	if errNo := hub.Rename(ctx, "share1", hub, "share1-new", 0); errNo != syscall.EROFS {
		t.Errorf("hub.Rename = %v, want EROFS", errNo)
	}
	if errNo := hub.Setattr(ctx, nil, &fuse.SetAttrIn{}, &aOut); errNo != syscall.EROFS {
		t.Errorf("hub.Setattr = %v, want EROFS", errNo)
	}
	if errNo := hub.Removexattr(ctx, "user.test"); errNo != syscall.EROFS {
		t.Errorf("hub.Removexattr = %v, want EROFS", errNo)
	}

	stream, errNo := hub.Readdir(ctx)
	if errNo != 0 {
		t.Fatalf("hub.Readdir = %v, want 0", errNo)
	}
	var count int
	for stream.HasNext() {
		entry, err := stream.Next()
		if err != 0 {
			t.Fatalf("stream.Next = %v", err)
		}
		count++
		if entry.Ino <= 1 {
			t.Errorf("entry %q has invalid Ino = %d, want > 1", entry.Name, entry.Ino)
		}
	}
	if count != 2 {
		t.Errorf("Readdir entries count = %d, want 2", count)
	}
}

// TestSafeFileOperations verifies safeFile operations including Allocate, locking, and revocation.
func TestSafeFileOperations(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)

	hidden := buildHiddenSet(defaultHiddenEntries())
	slot := newShareSlot(1, "test", srcDir, false, "", root.root, hidden, false, config.VCSMask)
	root.slot = slot

	file := filepath.Join(srcDir, "testfile.txt")
	if err := os.WriteFile(file, []byte("hello world data here\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var eOut fuse.EntryOut
	ino, errNo := root.Lookup(ctx, "testfile.txt", &eOut)
	if errNo != 0 {
		t.Fatalf("Lookup testfile.txt: %v", errNo)
	}
	root.AddChild("testfile.txt", ino, true)
	node := ino.Operations().(*filteredNode)
	node.slot = slot

	roFH, _, errNo := node.Open(ctx, syscall.O_RDONLY)
	if errNo != 0 {
		t.Fatalf("Open O_RDONLY: %v", errNo)
	}
	sfRO := roFH.(*safeFile)

	if allocErr := sfRO.Allocate(ctx, 0, 1024, 0); allocErr != syscall.EBADF {
		t.Errorf("sfRO.Allocate = %v, want EBADF", allocErr)
	}

	if err := sfRO.Flush(ctx); err != 0 {
		t.Errorf("sfRO.Flush = %v, want 0", err)
	}
	if err := sfRO.Fsync(ctx, 0); err != 0 {
		t.Errorf("sfRO.Fsync = %v, want 0", err)
	}
	if n, err := sfRO.Lseek(ctx, 5, 0); err != 0 || n != 5 {
		t.Errorf("sfRO.Lseek = (%d, %v), want (5, 0)", n, err)
	}

	// Verify POSIX lock acquire, Getlk probe, Setlkw, and unlock using real fcntl locks.
	rdLock := fuse.FileLock{Start: 0, End: 10, Typ: syscall.F_RDLCK}
	var lkOut fuse.FileLock
	if lErr := sfRO.Setlk(ctx, 1, &rdLock, 0); lErr != 0 {
		t.Fatalf("sfRO.Setlk(F_RDLCK) = %v, want 0", lErr)
	}
	if gErr := sfRO.Getlk(ctx, 1, &rdLock, 0, &lkOut); gErr != 0 {
		t.Fatalf("sfRO.Getlk(F_RDLCK) = %v, want 0", gErr)
	}
	if lkOut.Typ != syscall.F_UNLCK {
		t.Errorf("sfRO.Getlk type = %d, want F_UNLCK (%d)", lkOut.Typ, syscall.F_UNLCK)
	}
	if lwErr := sfRO.Setlkw(ctx, 1, &rdLock, 0); lwErr != 0 {
		t.Errorf("sfRO.Setlkw(F_RDLCK) = %v, want 0", lwErr)
	}
	unLock := fuse.FileLock{Start: 0, End: 10, Typ: syscall.F_UNLCK}
	if uErr := sfRO.Setlk(ctx, 1, &unLock, 0); uErr != 0 {
		t.Errorf("sfRO.Setlk(F_UNLCK) = %v, want 0", uErr)
	}

	// Hold an OFD write lock on a separate host FD and verify Getlk detects contention and Setlk returns EAGAIN.
	holder, err := os.OpenFile(file, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("OpenFile holder: %v", err)
	}
	defer closeIgnoreErr(holder)
	ofdWr := unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart, Start: 0, Len: 16}
	if ofdErr := unix.FcntlFlock(holder.Fd(), unix.F_OFD_SETLK, &ofdWr); ofdErr == nil {
		probeWr := fuse.FileLock{Start: 0, End: 16, Typ: syscall.F_RDLCK}
		var conflictOut fuse.FileLock
		if gErr := sfRO.Getlk(ctx, 2, &probeWr, 0, &conflictOut); gErr != 0 {
			t.Errorf("sfRO.Getlk under contention = %v, want 0", gErr)
		} else if conflictOut.Typ != syscall.F_WRLCK {
			t.Errorf("sfRO.Getlk under contention Typ = %d, want F_WRLCK (%d)", conflictOut.Typ, syscall.F_WRLCK)
		}
		if sErr := sfRO.Setlk(ctx, 2, &probeWr, 0); sErr != syscall.EAGAIN && sErr != syscall.EACCES {
			t.Errorf("sfRO.Setlk under contention = %v, want EAGAIN or EACCES", sErr)
		}
	}

	mustRelease(t, ctx, sfRO)

	_, rwFH, _, errNo := root.Create(ctx, "alloc.txt", syscall.O_RDWR, 0o644, &eOut)
	if errNo != 0 {
		t.Fatalf("Create alloc.txt: %v", errNo)
	}
	sfRW := rwFH.(*safeFile)

	// Happy path for safeFile.Allocate.
	if allocErr := sfRW.Allocate(ctx, 0, 1024, 0); allocErr != 0 && allocErr != syscall.EOPNOTSUPP {
		t.Errorf("sfRW.Allocate happy path = %v, want 0", allocErr)
	} else if allocErr == 0 {
		info, stErr := os.Stat(filepath.Join(srcDir, "alloc.txt"))
		if stErr != nil {
			t.Fatal(stErr)
		}
		if info.Size() < 1024 {
			t.Errorf("alloc.txt size after Allocate = %d, want >= 1024", info.Size())
		}
	}

	sfRW.revoke(syscall.EROFS)
	if allocErr := sfRW.Allocate(ctx, 0, 1024, 0); allocErr != syscall.EROFS {
		t.Errorf("sfRW.Allocate revoked = %v, want EROFS", allocErr)
	}
	var sxOut fuse.StatxOut
	if sxErr := sfRW.Statx(ctx, 0, unix.STATX_BASIC_STATS, &sxOut); sxErr != syscall.EROFS {
		t.Errorf("sfRW.Statx revoked (EROFS) = %v, want EROFS", sxErr)
	}
	releaseIgnoreErr(ctx, sfRW)

	// Verify safeFile.Statx also returns ESTALE after share revocation.
	_, rwFH2, _, errNo := root.Create(ctx, "alloc2.txt", syscall.O_RDWR, 0o644, &eOut)
	if errNo != 0 {
		t.Fatalf("Create alloc2.txt: %v", errNo)
	}
	sfRW2 := rwFH2.(*safeFile)
	sfRW2.revoke(syscall.ESTALE)
	if sxErr := sfRW2.Statx(ctx, 0, unix.STATX_BASIC_STATS, &sxOut); sxErr != syscall.ESTALE {
		t.Errorf("sfRW2.Statx revoked (ESTALE) = %v, want ESTALE", sxErr)
	}
	releaseIgnoreErr(ctx, sfRW2)
}

// TestComputeStableInoZeroSlotID verifies that computeStableIno never returns 0 or 1.
func TestComputeStableInoZeroSlotID(t *testing.T) {
	for slotID := uint64(0); slotID <= 2; slotID++ {
		for dev := uint64(0); dev <= 3; dev++ {
			for rootDev := uint64(0); rootDev <= 3; rootDev++ {
				for ino := uint64(0); ino <= 5; ino++ {
					result := computeStableIno(slotID, rootDev, dev, ino)
					if result <= 1 {
						t.Errorf("computeStableIno(%d, %d, %d, %d) = %d, want > 1", slotID, rootDev, dev, ino, result)
					}
				}
			}
		}
	}
}

// TestHubControlSocketSecurityAndProtocols verifies oversized payload rejection, JSON validation, and peer UID verification.
func TestHubControlSocketSecurityAndProtocols(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	hub, err := NewWorkspaceHubWithOptions(nil, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()

	sockPath := filepath.Join(base, "ws.sock")
	ln, err := listenVerifiedUnixSocket(sockPath, hub)
	if err != nil {
		t.Fatalf("listenVerifiedUnixSocket: %v", err)
	}
	defer closeIgnoreErr(ln)

	sendRaw := func(payload []byte) hubControlResponse {
		t.Helper()
		addr := &net.UnixAddr{Name: sockPath, Net: "unix"}
		c, dialErr := net.DialUnix("unix", nil, addr)
		if dialErr != nil {
			t.Fatalf("Dial ws.sock: %v", dialErr)
		}
		defer closeIgnoreErr(c)
		if _, wErr := c.Write(payload); wErr != nil {
			t.Fatalf("Write ws.sock: %v", wErr)
		}
		if cwErr := c.CloseWrite(); cwErr != nil {
			t.Fatalf("CloseWrite ws.sock: %v", cwErr)
		}
		var out hubControlResponse
		if dErr := json.NewDecoder(c).Decode(&out); dErr != nil {
			t.Fatalf("Decode ws.sock response: %v", dErr)
		}
		return out
	}

	bigBuf := bytes.Repeat([]byte{'a'}, maxHubControlBytes+100)
	if resp := sendRaw(bigBuf); resp.OK || !strings.Contains(resp.Error, "oversized") {
		t.Errorf("expected oversized payload rejection, got %+v", resp)
	}
	if resp2 := sendRaw([]byte("{invalid json\n")); resp2.OK || !strings.Contains(resp2.Error, "invalid JSON") {
		t.Errorf("expected invalid JSON rejection, got %+v", resp2)
	}
	if resp3 := sendRaw([]byte(`{"op":"unknown_test_op"}` + "\n")); resp3.OK || !strings.Contains(resp3.Error, "unknown hub operation") {
		t.Errorf("expected unknown operation rejection, got %+v", resp3)
	}
	if resp4 := sendRaw([]byte(`{"op":"add"}` + "\n")); resp4.OK || !strings.Contains(resp4.Error, "missing share configuration") {
		t.Errorf("expected missing share configuration rejection, got %+v", resp4)
	}
	if resp5 := sendRaw([]byte(`{"op":"set","name":"missing"}` + "\n")); resp5.OK || !strings.Contains(resp5.Error, "nothing to update") {
		t.Errorf("expected nothing-to-update rejection on empty set, got %+v", resp5)
	}
	roVal := true
	if _, sErr := SetHubShare(sockPath, "nonexistent", &roVal, nil, false); sErr == nil || !strings.Contains(sErr.Error(), "not mounted") {
		t.Errorf("SetHubShare(nonexistent) = %v, want not mounted error", sErr)
	}
	if rErr := RemoveHubShare(sockPath, "nonexistent", false); rErr == nil || !strings.Contains(rErr.Error(), "not mounted") {
		t.Errorf("RemoveHubShare(nonexistent) = %v, want not mounted error", rErr)
	}

	uConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	defer closeIgnoreErr(uConn)

	if err := verifyPeerUID(uConn, uint32(os.Geteuid())); err != nil {
		t.Errorf("verifyPeerUID matching UID failed: %v", err)
	}
	if err := verifyPeerUID(uConn, uint32(os.Geteuid())+9999); err == nil {
		t.Error("verifyPeerUID mismatched UID want error, got nil")
	}
}

// TestWorkspaceHubConcurrentSharesAndIO runs concurrent share modifications and file operations under race detector.
func TestWorkspaceHubConcurrentSharesAndIO(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	initial := []HubShareConfig{
		{GuestName: "proj", HostPath: projDir, ReadOnly: false, VCSPolicy: config.VCSMask},
	}
	hub, err := NewWorkspaceHubWithOptions(initial, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	sockPath := filepath.Join(base, "ws.sock")
	ln, err := listenVerifiedUnixSocket(sockPath, hub)
	if err != nil {
		t.Fatalf("listenVerifiedUnixSocket: %v", err)
	}
	defer closeIgnoreErr(ln)

	var dynDirs [3]string
	for i := range dynDirs {
		dynDirs[i] = filepath.Join(base, fmt.Sprintf("dyn%d", i))
		if err := os.MkdirAll(dynDirs[i], 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dynDirs[i], "data.txt"), []byte("hello\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var (
		wg      sync.WaitGroup
		adds    atomic.Int64
		lookups atomic.Int64
	)
	stop := make(chan struct{})

	for i := 0; i < len(dynDirs); i++ {
		wg.Add(1)
		go func(id int, dir string) {
			defer wg.Done()
			shareName := fmt.Sprintf("dyn%d", id)
			ro := true
			rw := false
			vcsAllow := config.VCSAllow
			vcsMask := config.VCSMask

			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, aErr := AddHubShare(sockPath, HubShareConfig{
					GuestName: shareName,
					HostPath:  dir,
					ReadOnly:  false,
					VCSPolicy: config.VCSMask,
				}); aErr == nil {
					adds.Add(1)
				}
				// Race stress loop ignores expected concurrent mutation errors.
				_, _ = SetHubShare(sockPath, shareName, &ro, nil, true)
				// Race stress loop ignores expected concurrent mutation errors.
				_, _ = SetHubShare(sockPath, shareName, &rw, &vcsAllow, true)
				// Race stress loop ignores expected concurrent mutation errors.
				_, _ = SetHubShare(sockPath, shareName, nil, &vcsMask, true)
				// Race stress loop ignores expected concurrent removal errors.
				_ = RemoveHubShare(sockPath, shareName, true)
				time.Sleep(2 * time.Millisecond)
			}
		}(i, dynDirs[i])
	}

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var eOut fuse.EntryOut
			for {
				select {
				case <-stop:
					return
				default:
				}
				// Race stress loop reads share list to exercise hub locking.
				_ = hub.listShares()
				stream, errNo := hub.Readdir(ctx)
				if errNo == 0 && stream != nil {
					for stream.HasNext() {
						// Race stress loop drains directory entries while shares change.
						_, _ = stream.Next()
					}
				}
				if _, lErr := hub.Lookup(ctx, "proj", &eOut); lErr == 0 {
					lookups.Add(1)
				}
				time.Sleep(2 * time.Millisecond)
			}
		}()
	}

	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()

	if adds.Load() == 0 {
		t.Error("expected at least one successful AddHubShare during concurrent stress test")
	}
	if lookups.Load() == 0 {
		t.Error("expected at least one successful hub.Lookup during concurrent stress test")
	}
}

// TestCheckHostSupport verifies FUSE host support checks and mount input validation.
func TestCheckHostSupport(t *testing.T) {
	base := t.TempDir()

	t.Run("empty directory path", func(t *testing.T) {
		if err := CheckHostSupport(""); err == nil {
			t.Fatal("expected error for empty parent directory")
		}
	})

	t.Run("missing directory path", func(t *testing.T) {
		if err := CheckHostSupport(filepath.Join(base, "missing-dir")); err == nil {
			t.Fatal("expected error for missing parent directory")
		}
	})

	t.Run("non-directory parent path", func(t *testing.T) {
		filePath := filepath.Join(base, "file-not-dir")
		if err := os.WriteFile(filePath, []byte("probe"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckHostSupport(filePath); err == nil {
			t.Fatal("expected error for non-directory parent path")
		}
	})

	t.Run("symlinked parent directory", func(t *testing.T) {
		realParent := filepath.Join(base, "real-parent")
		if err := os.MkdirAll(realParent, 0o700); err != nil {
			t.Fatal(err)
		}
		symParent := filepath.Join(base, "sym-parent")
		if err := os.Symlink(realParent, symParent); err != nil {
			t.Fatal(err)
		}
		err := checkHostSupportWith(symParent, func() int { return 1000 }, exec.LookPath)
		if err == nil || !strings.Contains(err.Error(), "symlinked") {
			t.Fatalf("checkHostSupportWith(symlink) = %v, want symlink error", err)
		}
	})

	t.Run("non-root missing fusermount3 and fusermount", func(t *testing.T) {
		validDir := filepath.Join(base, "missing-helper-parent")
		if err := os.MkdirAll(validDir, 0o700); err != nil {
			t.Fatal(err)
		}
		var looked []string
		err := checkHostSupportWithDeps(
			validDir,
			func() error { return nil },
			func() int { return 1000 },
			func(bin string) (string, error) {
				looked = append(looked, bin)
				return "", exec.ErrNotFound
			},
		)
		if err == nil || !strings.Contains(err.Error(), "fusermount3 is missing") {
			t.Fatalf("checkHostSupportWithDeps(missing helpers) = %v, want fusermount3 missing error", err)
		}
		if !slices.Equal(looked, []string{"fusermount3", "fusermount"}) {
			t.Errorf("lookPath order = %v, want [fusermount3 fusermount]", looked)
		}
	})

	t.Run("non-root fallback to fusermount", func(t *testing.T) {
		validDir := filepath.Join(base, "fallback-helper-parent")
		if err := os.MkdirAll(validDir, 0o700); err != nil {
			t.Fatal(err)
		}
		var looked []string
		err := checkHostSupportWithDeps(
			validDir,
			func() error { return nil },
			func() int { return 1000 },
			func(bin string) (string, error) {
				looked = append(looked, bin)
				if bin == "fusermount3" {
					return "", exec.ErrNotFound
				}
				return "/usr/bin/fusermount", nil
			},
		)
		if !slices.Equal(looked, []string{"fusermount3", "fusermount"}) {
			t.Errorf("lookPath fallback order = %v, want [fusermount3 fusermount]", looked)
		}
		if err != nil && strings.Contains(err.Error(), "fusermount3 is missing") {
			t.Fatalf("fallback to fusermount failed helper check: %v", err)
		}
	})

	t.Run("mount validation errors", func(t *testing.T) {
		validMnt := t.TempDir()
		cases := []struct {
			name string
			src  string
			mnt  string
		}{
			{"both empty", "", ""},
			{"empty srcDir", "", validMnt},
			{"empty mntDir", base, ""},
			{"nonexistent srcDir", filepath.Join(base, "missing-src"), validMnt},
			{"nonexistent mntDir", base, filepath.Join(base, "non-existent-mnt")},
		}
		for _, tc := range cases {
			if _, err := mount(tc.src, tc.mnt, nil); err == nil {
				t.Errorf("mount(%s: src=%q, mnt=%q) succeeded, want error", tc.name, tc.src, tc.mnt)
			}
		}
	})

	t.Run("live mount check", func(t *testing.T) {
		validDir := filepath.Join(base, "probe-parent")
		if err := os.MkdirAll(validDir, 0o700); err != nil {
			t.Fatal(err)
		}
		err := CheckHostSupport(validDir)
		if err != nil {
			t.Skipf("skipping live mount check: %v", err)
		}
	})
}

// TestFilteredNodeGetattrSetattrFsyncdir verifies Getattr, Setattr timestamp handling, and Fsyncdir.
func TestFilteredNodeGetattrSetattrFsyncdir(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)

	// Test FilteredNode.Getattr directly on root directory.
	var rootAttr fuse.AttrOut
	if errno := root.Getattr(ctx, nil, &rootAttr); errno != 0 {
		t.Fatalf("root.Getattr failed: %v", errno)
	}
	if (rootAttr.Mode & syscall.S_IFDIR) == 0 {
		t.Errorf("expected directory mode on root, got %o", rootAttr.Mode)
	}

	// Create test file in share.
	testFile := filepath.Join(srcDir, "attr-test.txt")
	if err := os.WriteFile(testFile, []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var eOut fuse.EntryOut
	ino, errno := root.Lookup(ctx, "attr-test.txt", &eOut)
	if errno != 0 {
		t.Fatalf("root.Lookup(attr-test.txt): %v", errno)
	}
	root.AddChild("attr-test.txt", ino, true)
	fileNode := ino.Operations().(*filteredNode)

	// Test FilteredNode.Getattr directly on regular file.
	var fileAttr fuse.AttrOut
	if errno := fileNode.Getattr(ctx, nil, &fileAttr); errno != 0 {
		t.Fatalf("fileNode.Getattr failed: %v", errno)
	}
	if fileAttr.Size != 12 {
		t.Errorf("fileNode.Getattr size = %d, want 12", fileAttr.Size)
	}

	// Test FilteredNode.Setattr with FATTR_ATIME and FATTR_MTIME to exercise buildTimespecs.
	targetTime := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	var setIn fuse.SetAttrIn
	setIn.Valid = fuse.FATTR_ATIME | fuse.FATTR_MTIME
	setIn.Atime = uint64(targetTime.Unix())
	setIn.Atimensec = uint32(targetTime.Nanosecond())
	setIn.Mtime = uint64(targetTime.Unix())
	setIn.Mtimensec = uint32(targetTime.Nanosecond())

	var setOut fuse.AttrOut
	if errno := fileNode.Setattr(ctx, nil, &setIn, &setOut); errno != 0 {
		t.Fatalf("fileNode.Setattr with atime/mtime failed: %v", errno)
	}
	if setOut.Mtime != uint64(targetTime.Unix()) {
		t.Errorf("setOut.Mtime = %d, want %d", setOut.Mtime, targetTime.Unix())
	}

	// Test filteredDir.Fsyncdir.
	dirFH, _, odErrno := root.OpendirHandle(ctx, 0)
	if odErrno != 0 {
		t.Fatalf("root.OpendirHandle failed: %v", odErrno)
	}
	fDir := dirFH.(*filteredDir)

	// Call Fsyncdir on active directory handle.
	if fErr := fDir.Fsyncdir(ctx, 0); fErr != 0 && fErr != syscall.ENOTSUP && fErr != syscall.EINVAL {
		t.Errorf("fDir.Fsyncdir active = %v, want 0 or ENOTSUP", fErr)
	}

	// Revoke directory handle and verify Fsyncdir returns revocation error.
	fDir.revoke(syscall.ESTALE)
	if errno := fDir.Fsyncdir(ctx, 0); errno != syscall.ESTALE {
		t.Errorf("fDir.Fsyncdir when revoked = %v, want ESTALE", errno)
	}
	fDir.Releasedir(ctx, 0)
}

func TestStatAtNoFollow(t *testing.T) {
	dir := t.TempDir()
	regPath := filepath.Join(dir, "reg.txt")
	if err := os.WriteFile(regPath, []byte("payload"), 0o640); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(dir, "sub")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink("reg.txt", symPath); err != nil {
		t.Fatal(err)
	}

	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFD(dirFD)

	var st syscall.Stat_t
	var btime syscall.Timespec
	if err := statAtNoFollow(dirFD, "reg.txt", &st, &btime); err != nil {
		t.Fatalf("statAtNoFollow(reg.txt): %v", err)
	}
	if (st.Mode&syscall.S_IFMT) != syscall.S_IFREG || st.Size != 7 {
		t.Errorf("reg.txt stat = (mode=%#o size=%d), want regular size 7", st.Mode, st.Size)
	}

	if err := statAtNoFollow(dirFD, "link.txt", &st, &btime); err != nil {
		t.Fatalf("statAtNoFollow(link.txt): %v", err)
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFLNK {
		t.Errorf("link.txt mode = %#o, want S_IFLNK (no follow)", st.Mode)
	}

	if err := statAtNoFollow(dirFD, "", &st, &btime); err != nil {
		t.Fatalf("statAtNoFollow(empty path): %v", err)
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFDIR {
		t.Errorf("dir empty-path mode = %#o, want S_IFDIR", st.Mode)
	}

	if err := statAtNoFollow(dirFD, "missing.txt", &st, &btime); !errors.Is(err, syscall.ENOENT) {
		t.Errorf("statAtNoFollow(missing) = %v, want ENOENT", err)
	}
}

func TestVCSAllowConfigPointerSubtreeAndWhiteoutProtection(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "repo")

	for _, d := range []string{
		dataDir,
		filepath.Join(repoDir, ".git", "hooks"),
		filepath.Join(repoDir, ".git", "modules", "sub"),
		filepath.Join(repoDir, ".git", "worktrees", "wt1"),
		filepath.Join(repoDir, ".jj", "repo"),
		filepath.Join(repoDir, ".sl"),
		filepath.Join(repoDir, ".bzr", "branch"),
		filepath.Join(repoDir, ".hg", "hgrc.d"),
		filepath.Join(repoDir, "sub"),
		filepath.Join(repoDir, "stage", "hooks"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for rel, content := range map[string]string{
		"main.go":                   "package main\n",
		".git/config":               "[core]\n",
		".git/commondir":            "../..\n",
		".git/modules/sub/config":   "[core]\n",
		".git/worktrees/wt1/config": "[core]\n",
		".git/hooks/pre-commit":     "#!/bin/sh\nexit 0\n",
		".jj/repo/config.toml":      "[user]\n",
		".sl/config":                "[ui]\n",
		".bzr/branch/branch.conf":   "parent_location = .\n",
		".hg/hgrc.d/custom.rc":      "[hooks]\n",
		"stage/hooks/pre-commit":    "#!/bin/sh\nid\n",
		"stage/config":              "[core]\n\thooksPath = /tmp\n",
		".deleted-note.txt":         "visible-note\n",
	} {
		if err := os.WriteFile(filepath.Join(repoDir, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
	}, HubOptions{
		HomeReal: base,
		DataDir:  dataDir,
	})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()

	slot := hub.slots["repo"]
	repoRoot := buildRootFilteredNode(slot.root, slot)
	initTestNodeFS(repoRoot)

	lookupAttach := func(parent *filteredNode, parts ...string) *filteredNode {
		t.Helper()
		cur := parent
		var eOut fuse.EntryOut
		for _, p := range parts {
			ino, lErr := cur.Lookup(ctx, p, &eOut)
			if lErr != 0 {
				t.Fatalf("Lookup(%q): %v", p, lErr)
			}
			cur.AddChild(p, ino, true)
			cur = ino.Operations().(*filteredNode)
		}
		return cur
	}

	// Verify .deleted-note.txt is NOT spuriously hidden by stale .deleted prefix checks.
	delNode := lookupAttach(repoRoot, ".deleted-note.txt")
	delFH, _, dOpenErr := delNode.Open(ctx, syscall.O_RDONLY)
	if dOpenErr != 0 {
		t.Fatalf("Open(.deleted-note.txt) = %v, want 0", dOpenErr)
	}
	mustRelease(t, ctx, delFH.(fs.FileReleaser))

	// 1. Executable VCS config files are write-protected under VCSAllow, and safeFile.Getattr masks 0o222.
	for _, cfgParts := range [][]string{
		{".git", "config"},
		{".git", "commondir"},
		{".git", "modules", "sub", "config"},
		{".git", "worktrees", "wt1", "config"},
		{".jj", "repo", "config.toml"},
		{".sl", "config"},
		{".bzr", "branch", "branch.conf"},
		{".hg", "hgrc.d", "custom.rc"},
		{".git", "hooks", "pre-commit"},
	} {
		parentNode := lookupAttach(repoRoot, cfgParts[:len(cfgParts)-1]...)
		leaf := cfgParts[len(cfgParts)-1]
		leafNode := lookupAttach(parentNode, leaf)

		if _, _, oErr := leafNode.Open(ctx, syscall.O_RDWR); oErr != syscall.EPERM {
			t.Errorf("Open(%v, O_RDWR) = %v, want EPERM", cfgParts, oErr)
		}
		if uErr := parentNode.Unlink(ctx, leaf); uErr != syscall.EPERM {
			t.Errorf("Unlink(%v) = %v, want EPERM", cfgParts, uErr)
		}
		var sOut fuse.AttrOut
		setIn := fuse.SetAttrIn{}
		setIn.Valid = fuse.FATTR_SIZE
		setIn.Size = 0
		if sErr := leafNode.Setattr(ctx, nil, &setIn, &sOut); sErr != syscall.EPERM {
			t.Errorf("Setattr(%v) = %v, want EPERM", cfgParts, sErr)
		}

		roFH, _, oErr := leafNode.Open(ctx, syscall.O_RDONLY)
		if oErr != 0 {
			t.Fatalf("Open(%v, O_RDONLY) = %v, want 0", cfgParts, oErr)
		}
		sf := roFH.(*safeFile)
		if gErr := sf.Getattr(ctx, &sOut); gErr != 0 {
			t.Fatalf("safeFile.Getattr(%v) = %v", cfgParts, gErr)
		}
		if sOut.Mode&0o222 != 0 {
			t.Errorf("safeFile.Getattr(%v) mode = %o, want write bits masked", cfgParts, sOut.Mode)
		}
		mustRelease(t, ctx, sf)
	}

	// 2. Create, Mknod, Link, and Symlink of nested .git pointer files fail with EPERM under VCSAllow.
	subNode := lookupAttach(repoRoot, "sub")
	mainNode := lookupAttach(repoRoot, "main.go")
	var eOut fuse.EntryOut
	if _, _, _, cErr := subNode.Create(ctx, ".git", syscall.O_RDWR, 0o644, &eOut); cErr != syscall.EPERM {
		t.Errorf("subNode.Create(.git) = %v, want EPERM", cErr)
	}
	if _, mErr := subNode.Mknod(ctx, ".git", syscall.S_IFREG|0o644, 0, &eOut); mErr != syscall.EPERM {
		t.Errorf("subNode.Mknod(.git) = %v, want EPERM", mErr)
	}
	if _, lErr := subNode.Link(ctx, mainNode, ".git", &eOut); lErr != syscall.EPERM {
		t.Errorf("subNode.Link(.git) = %v, want EPERM", lErr)
	}
	if _, sErr := subNode.Symlink(ctx, "../main.go", ".git", &eOut); sErr != syscall.EPERM {
		t.Errorf("subNode.Symlink(.git) = %v, want EPERM", sErr)
	}

	// 3. RENAME_WHITEOUT fails with EPERM, and conflicting/unknown rename flags fail with EINVAL.
	if wErr := repoRoot.Rename(ctx, "main.go", repoRoot, "main2.go", unix.RENAME_WHITEOUT); wErr != syscall.EPERM {
		t.Errorf("Rename(RENAME_WHITEOUT) = %v, want EPERM", wErr)
	}
	if iErr := repoRoot.Rename(ctx, "main.go", repoRoot, "main2.go", unix.RENAME_NOREPLACE|unix.RENAME_EXCHANGE); iErr != syscall.EINVAL {
		t.Errorf("Rename(NOREPLACE|EXCHANGE) = %v, want EINVAL", iErr)
	}
	if iErr := repoRoot.Rename(ctx, "main.go", repoRoot, "main2.go", 1<<15); iErr != syscall.EINVAL {
		t.Errorf("Rename(unknown flag) = %v, want EINVAL", iErr)
	}

	// 4. Subtree Rename of staged directory containing hooks/config into .git/modules fails with EPERM.
	gitModulesNode := lookupAttach(repoRoot, ".git", "modules")
	if rErr := repoRoot.Rename(ctx, "stage", gitModulesNode, "planted", 0); rErr != syscall.EPERM {
		t.Errorf("Rename(stage -> .git/modules/planted) = %v, want EPERM", rErr)
	}
	// Moving .git/modules/sub (which contains protected config) to another name inside .git/modules also fails with EPERM.
	if rErr := gitModulesNode.Rename(ctx, "sub", gitModulesNode, "sub-moved", 0); rErr != syscall.EPERM {
		t.Errorf("Rename(.git/modules/sub -> sub-moved) = %v, want EPERM", rErr)
	}
}

func TestSymlinkDepthReductionAndExchangeRename(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)

	for _, d := range []string{
		filepath.Join(srcDir, "a", "b", "c", "dir"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "peer.go"), []byte("package peer\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	lookupAttach := func(parent *filteredNode, parts ...string) *filteredNode {
		t.Helper()
		cur := parent
		var eOut fuse.EntryOut
		for _, p := range parts {
			ino, lErr := cur.Lookup(ctx, p, &eOut)
			if lErr != 0 {
				t.Fatalf("Lookup(%q): %v", p, lErr)
			}
			cur.AddChild(p, ino, true)
			cur = ino.Operations().(*filteredNode)
		}
		return cur
	}

	nodeA := lookupAttach(root, "a")
	nodeB := lookupAttach(nodeA, "b")
	nodeC := lookupAttach(nodeB, "c")
	nodeDir := lookupAttach(nodeC, "dir")

	var eOut fuse.EntryOut
	// Valid relative symlink at depth 3: ../../../main.go
	symIno, sErr := nodeC.Symlink(ctx, "../../../main.go", "escape", &eOut)
	if sErr != 0 {
		t.Fatalf("nodeC.Symlink(escape -> ../../../main.go): %v", sErr)
	}
	nodeC.AddChild("escape", symIno, true)

	// Moving escape to depth 0, 1, or 2 must fail with EPERM because ../../../ escapes above share root!
	if rErr := nodeC.Rename(ctx, "escape", root, "escape", 0); rErr != syscall.EPERM {
		t.Errorf("Rename(a/b/c/escape -> escape) = %v, want EPERM", rErr)
	}
	if rErr := nodeC.Rename(ctx, "escape", nodeA, "escape", 0); rErr != syscall.EPERM {
		t.Errorf("Rename(a/b/c/escape -> a/escape) = %v, want EPERM", rErr)
	}
	if rErr := nodeC.Rename(ctx, "escape", nodeB, "escape", 0); rErr != syscall.EPERM {
		t.Errorf("Rename(a/b/c/escape -> a/b/escape) = %v, want EPERM", rErr)
	}
	// RENAME_EXCHANGE with root file must also fail with EPERM!
	if rErr := nodeC.Rename(ctx, "escape", root, "peer.go", unix.RENAME_EXCHANGE); rErr != syscall.EPERM {
		t.Errorf("Rename(RENAME_EXCHANGE a/b/c/escape <-> peer.go) = %v, want EPERM", rErr)
	}
	// Moving escape at the same depth (depth 3) succeeds!
	if rErr := nodeC.Rename(ctx, "escape", nodeC, "same_depth_ok", 0); rErr != 0 {
		t.Fatalf("Rename(a/b/c/escape -> a/b/c/same_depth_ok) = %v, want 0", rErr)
	}

	// Subtree symlink at depth 4: ../../../../main.go inside a/b/c/dir/link
	subSymIno, sErr := nodeDir.Symlink(ctx, "../../../../main.go", "link", &eOut)
	if sErr != 0 {
		t.Fatalf("nodeDir.Symlink(link): %v", sErr)
	}
	nodeDir.AddChild("link", subSymIno, true)
	if rErr := nodeC.Rename(ctx, "dir", root, "moved_dir", 0); rErr != syscall.EPERM {
		t.Errorf("Rename(a/b/c/dir -> moved_dir) = %v, want EPERM", rErr)
	}

	// Valid RENAME_EXCHANGE between two regular files at root succeeds.
	if rErr := root.Rename(ctx, "main.go", root, "peer.go", unix.RENAME_EXCHANGE); rErr != 0 {
		t.Errorf("Rename(RENAME_EXCHANGE main.go <-> peer.go) = %v, want 0", rErr)
	}
}

func TestRegisterRaceAndOpenFDRenameRevocation(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "normal.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.CloseAll()

	sockPath := filepath.Join(base, "ws.sock")
	ln, err := listenVerifiedUnixSocket(sockPath, hub)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIgnoreErr(ln)

	slot := hub.slots["repo"]

	// 1. Direct registerFile and registerDir policy checks.
	slot.setVCSPolicy(config.VCSMask)
	vcsSF := &safeFile{writable: false}
	vcsSF.isVCS.Store(true)
	if regErr := slot.registerFile(vcsSF); regErr != syscall.ESTALE {
		t.Errorf("registerFile(isVCS under VCSMask) = %v, want ESTALE", regErr)
	}
	vcsDir := &filteredDir{}
	vcsDir.isVCS.Store(true)
	if regErr := slot.registerDir(vcsDir); regErr != syscall.ESTALE {
		t.Errorf("registerDir(isVCS under VCSMask) = %v, want ESTALE", regErr)
	}

	slot.setVCSPolicy(config.VCSAllow)
	hookSF := &safeFile{writable: true}
	hookSF.isHook.Store(true)
	if regErr := slot.registerFile(hookSF); regErr != syscall.EROFS {
		t.Errorf("registerFile(writable isHook under VCSAllow) = %v, want EROFS", regErr)
	}

	// 2. Open normal.txt writable (isVCS=false), rename to .git/HEAD, then downgrade to VCSMask.
	repoRoot := buildRootFilteredNode(slot.root, slot)
	initTestNodeFS(repoRoot)

	var eOut fuse.EntryOut
	normIno, errNo := repoRoot.Lookup(ctx, "normal.txt", &eOut)
	if errNo != 0 {
		t.Fatalf("Lookup(normal.txt): %v", errNo)
	}
	repoRoot.AddChild("normal.txt", normIno, true)
	normNode := normIno.Operations().(*filteredNode)

	gitIno, errNo := repoRoot.Lookup(ctx, ".git", &eOut)
	if errNo != 0 {
		t.Fatalf("Lookup(.git): %v", errNo)
	}
	repoRoot.AddChild(".git", gitIno, true)
	gitNode := gitIno.Operations().(*filteredNode)

	fh, _, errNo := normNode.Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatalf("Open(normal.txt): %v", errNo)
	}
	sf := fh.(*safeFile)
	defer releaseIgnoreErr(ctx, sf)

	if slot.openWritableVCSCount() != 0 {
		t.Fatalf("expected 0 writable VCS handles before rename, got %d", slot.openWritableVCSCount())
	}
	if rErr := repoRoot.Rename(ctx, "normal.txt", gitNode, "HEAD", 0); rErr != 0 {
		t.Fatalf("Rename(normal.txt -> .git/HEAD): %v", rErr)
	}
	if slot.openWritableVCSCount() != 1 {
		t.Fatalf("expected 1 writable VCS handle after rename into .git/HEAD, got %d", slot.openWritableVCSCount())
	}

	vcsMask := config.VCSMask
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, false); err == nil || !strings.Contains(err.Error(), "open writable") {
		t.Fatalf("expected non-forced downgrade to VCSMask to fail on renamed handle, got %v", err)
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, true); err != nil {
		t.Fatalf("forced SetHubShare(VCSMask) failed: %v", err)
	}
	if _, wErr := sf.Write(ctx, []byte("after"), 0); wErr != syscall.ESTALE {
		t.Errorf("sf.Write after forced VCSMask downgrade = %v, want ESTALE", wErr)
	}

	// 3. Under VCSAllowHooks, open .git/config.lock writable, rename to .git/config, downgrade to VCSAllow -> EROFS.
	vcsHooks := config.VCSAllowHooks
	vcsAllow := config.VCSAllow
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsHooks, true); err != nil {
		t.Fatal(err)
	}
	gitIno2, errNo := repoRoot.Lookup(ctx, ".git", &eOut)
	if errNo != 0 {
		t.Fatalf("Lookup(.git) under VCSAllowHooks: %v", errNo)
	}
	repoRoot.AddChild(".git", gitIno2, true)
	gitNode2 := gitIno2.Operations().(*filteredNode)

	_, lockFH, _, cErr := gitNode2.Create(ctx, "config.lock", syscall.O_RDWR, 0o600, &eOut)
	if cErr != 0 {
		t.Fatalf("Create(.git/config.lock): %v", cErr)
	}
	lockSF := lockFH.(*safeFile)
	defer releaseIgnoreErr(ctx, lockSF)

	if slot.openWritableHookCount() != 0 {
		t.Fatalf("expected 0 writable hook handles before rename, got %d", slot.openWritableHookCount())
	}
	if rErr := gitNode2.Rename(ctx, "config.lock", gitNode2, "config", 0); rErr != 0 {
		t.Fatalf("Rename(.git/config.lock -> .git/config): %v", rErr)
	}
	if slot.openWritableHookCount() != 1 {
		t.Fatalf("expected 1 writable hook handle after rename to .git/config, got %d", slot.openWritableHookCount())
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, false); err == nil || !strings.Contains(err.Error(), "open writable") {
		t.Fatalf("expected non-forced downgrade to VCSAllow to fail, got %v", err)
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, true); err != nil {
		t.Fatalf("forced SetHubShare(VCSAllow) failed: %v", err)
	}
	if _, wErr := lockSF.Write(ctx, []byte("evil"), 0); wErr != syscall.EROFS {
		t.Errorf("lockSF.Write after forced VCSAllow downgrade = %v, want EROFS", wErr)
	}
}

func TestNonBlockingFIFOSetattrAndXattrOnSpecialNodes(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)

	fifoPath := filepath.Join(srcDir, "blocking.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("Mkfifo unsupported: %v", err)
	}

	var eOut fuse.EntryOut
	fifoIno, lErr := root.Lookup(ctx, "blocking.fifo", &eOut)
	if lErr != 0 {
		t.Fatalf("Lookup(blocking.fifo): %v", lErr)
	}
	root.AddChild("blocking.fifo", fifoIno, true)
	fifoNode := fifoIno.Operations().(*filteredNode)

	// Open WITHOUT O_NONBLOCK and Create onto existing FIFO must return EPERM without blocking!
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, _, errNo := fifoNode.Open(ctx, syscall.O_RDONLY); errNo != syscall.EPERM {
			t.Errorf("fifoNode.Open(O_RDONLY without O_NONBLOCK) = %v, want EPERM", errNo)
		}
		if _, _, errNo := fifoNode.Open(ctx, syscall.O_WRONLY); errNo != syscall.EPERM {
			t.Errorf("fifoNode.Open(O_WRONLY without O_NONBLOCK) = %v, want EPERM", errNo)
		}
		if _, _, _, errNo := root.Create(ctx, "blocking.fifo", syscall.O_WRONLY|syscall.O_TRUNC, 0o644, &eOut); errNo != syscall.EPERM {
			t.Errorf("root.Create(existing FIFO without O_EXCL) = %v, want EPERM", errNo)
		}
		pr, _, pErr := newPinnedRoot(srcDir)
		if pErr == nil {
			defer pr.Close()
			fSlot := newShareSlot(9, "blocking.fifo", fifoPath, true, "blocking.fifo", pr, root.hidden, false, config.VCSMask)
			fNode := &fileShareNode{slot: fSlot}
			if _, _, errNo := fNode.Open(ctx, syscall.O_RDONLY); errNo != syscall.EPERM {
				t.Errorf("fileShareNode.Open(FIFO) = %v, want EPERM", errNo)
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO Open/Create blocked host FUSE thread instead of failing closed via O_PATH")
	}

	// Setattr and all xattr operations on FIFO reject non-regular/non-dir node with EPERM.
	var aOut fuse.AttrOut
	setIn := fuse.SetAttrIn{}
	setIn.Valid = fuse.FATTR_MODE
	setIn.Mode = 0o644
	if errNo := fifoNode.Setattr(ctx, nil, &setIn, &aOut); errNo != syscall.EPERM {
		t.Errorf("fifoNode.Setattr = %v, want EPERM", errNo)
	}
	if _, errNo := fifoNode.Getxattr(ctx, "user.tag", make([]byte, 8)); errNo != syscall.EPERM {
		t.Errorf("fifoNode.Getxattr = %v, want EPERM", errNo)
	}
	if _, errNo := fifoNode.Listxattr(ctx, nil); errNo != syscall.EPERM {
		t.Errorf("fifoNode.Listxattr = %v, want EPERM", errNo)
	}
	if errNo := fifoNode.Setxattr(ctx, "user.tag", []byte("1"), 0); errNo != syscall.EPERM {
		t.Errorf("fifoNode.Setxattr = %v, want EPERM", errNo)
	}
	if errNo := fifoNode.Removexattr(ctx, "user.tag"); errNo != syscall.EPERM {
		t.Errorf("fifoNode.Removexattr = %v, want EPERM", errNo)
	}
}

func TestConcurrentRevokeReaddirentAndCopyFileRange(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)
	slot := newShareSlot(1, "race", srcDir, false, "", root.root, root.hidden, false, config.VCSMask)
	root.slot = slot

	for i := 0; i < 20; i++ {
		if err := os.WriteFile(filepath.Join(srcDir, fmt.Sprintf("f%02d.txt", i)), []byte("0123456789abcdef"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Concurrent Readdirent / Seekdir / Fsyncdir vs revoke under -race.
	for round := 0; round < 10; round++ {
		fh, _, odErr := root.OpendirHandle(ctx, 0)
		if odErr != 0 {
			t.Fatalf("OpendirHandle: %v", odErr)
		}
		d := fh.(*filteredDir)
		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := 0; k < 10; k++ {
					// Race probe ignores ESTALE returned during concurrent revoke.
					_, _ = d.Readdirent(ctx)
					// Race probe ignores ESTALE returned during concurrent revoke.
					_ = d.Seekdir(ctx, 0)
					// Race probe ignores ESTALE returned during concurrent revoke.
					_ = d.Fsyncdir(ctx, 0)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.revoke(syscall.ESTALE)
		}()
		wg.Wait()
		d.Releasedir(ctx, 0)
	}

	// 2. Concurrent opposite-direction CopyFileRange (A->B and B->A) + revoke without AB-BA deadlock.
	var eOut fuse.EntryOut
	inoA, errNo := root.Lookup(ctx, "f00.txt", &eOut)
	if errNo != 0 {
		t.Fatal(errNo)
	}
	root.AddChild("f00.txt", inoA, true)
	nodeA := inoA.Operations().(*filteredNode)
	nodeA.slot = slot

	inoB, errNo := root.Lookup(ctx, "f01.txt", &eOut)
	if errNo != 0 {
		t.Fatal(errNo)
	}
	root.AddChild("f01.txt", inoB, true)
	nodeB := inoB.Operations().(*filteredNode)
	nodeB.slot = slot

	fhA, _, errNo := nodeA.Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatal(errNo)
	}
	fhB, _, errNo := nodeB.Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatal(errNo)
	}
	sfA := fhA.(*safeFile)
	sfB := fhB.(*safeFile)

	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				// Race probe ignores ESTALE returned during concurrent revoke.
				_, _ = root.CopyFileRange(ctx, sfA, 0, inoB, sfB, 0, 4, 0)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				// Race probe ignores ESTALE returned during concurrent revoke.
				_, _ = root.CopyFileRange(ctx, sfB, 0, inoA, sfA, 0, 4, 0)
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(2 * time.Millisecond)
			sfA.revoke(syscall.ESTALE)
			sfB.revoke(syscall.ESTALE)
		}()
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("CopyFileRange deadlocked under concurrent opposite-direction copies and revoke")
	}
	releaseIgnoreErr(ctx, sfA)
	releaseIgnoreErr(ctx, sfB)
}

func TestHubContainmentDecodeSpecAndNodeOperations(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outsideBase, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	homeDir := filepath.Join(base, "home")
	dataDir := filepath.Join(homeDir, ".local", "share", "agbox")
	msbHome := filepath.Join(base, "custom-msb")
	repoDir := filepath.Join(homeDir, "repo")
	repoDir2 := filepath.Join(homeDir, "repo2")
	outsideProj := filepath.Join(outsideBase, "outside-proj")
	msbSub := filepath.Join(msbHome, "sandboxes")
	hardA := filepath.Join(homeDir, "hardA.txt")
	hardB := filepath.Join(homeDir, "hardB.txt")

	for _, d := range []string{
		dataDir,
		msbSub,
		filepath.Join(repoDir, ".GIT"),
		filepath.Join(repoDir, "sub", ".git"),
		repoDir2,
		outsideProj,
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, wf := range []struct {
		path string
		data string
		mode os.FileMode
	}{
		{filepath.Join(repoDir, ".GIT", "HEAD"), "ref: main\n", 0o644},
		{filepath.Join(repoDir, "sub", ".git", "HEAD"), "ref: sub\n", 0o644},
		{filepath.Join(repoDir, "sub", ".gitignore"), "*.tmp\n", 0o644},
		{filepath.Join(repoDir, "file.txt"), "hello world\n", 0o644},
		{filepath.Join(repoDir2, "second.txt"), "v2\n", 0o644},
		{hardA, "hard\n", 0o600},
	} {
		if err := os.WriteFile(wf.path, []byte(wf.data), wf.mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(hardA, hardB); err != nil {
		t.Fatal(err)
	}

	// 1. NewWorkspaceHubWithOptions enforces AllowOutsideHome=false, MSBHome blocklist, and writable single-file Nlink==1.
	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
	}, HubOptions{
		HomeReal:         homeDir,
		DataDir:          dataDir,
		MSBHome:          msbHome,
		AllowOutsideHome: false,
		MapGuestIDs:      true,
		GuestUID:         config.GuestUID,
		GuestGID:         config.GuestGID,
	})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	sockPath := filepath.Join(base, "sockdir", "ws.sock")
	ln, err := listenVerifiedUnixSocket(sockPath, hub)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIgnoreErr(ln)

	// Reject non-socket path and already-active socket in listenVerifiedUnixSocket.
	nonSock := filepath.Join(base, "not-a-sock")
	if err := os.WriteFile(nonSock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenVerifiedUnixSocket(nonSock, hub); err == nil {
		t.Error("expected listenVerifiedUnixSocket to reject regular file")
	}
	if _, err := listenVerifiedUnixSocket(sockPath, hub); err == nil || !strings.Contains(err.Error(), "already active") {
		t.Errorf("expected listenVerifiedUnixSocket to reject active hub socket, got %v", err)
	}

	if _, err := AddHubShare(sockPath, HubShareConfig{GuestName: "out", HostPath: outsideProj, ReadOnly: true, VCSPolicy: config.VCSMask}); err == nil || !strings.Contains(err.Error(), "outside $HOME") {
		t.Errorf("expected outside $HOME rejection on ws.sock add, got %v", err)
	}
	if _, err := AddHubShare(sockPath, HubShareConfig{GuestName: "msb", HostPath: msbSub, ReadOnly: true, VCSPolicy: config.VCSMask}); err == nil {
		t.Error("expected custom MSBHome subpath rejection on ws.sock add")
	}
	if _, err := AddHubShare(sockPath, HubShareConfig{GuestName: "hard", HostPath: hardA, ReadOnly: false, VCSPolicy: config.VCSMask}); err == nil || !strings.Contains(err.Error(), "multiple hard links") {
		t.Errorf("expected writable multi-hardlink single-file rejection, got %v", err)
	}

	// 2. Readdir fallback Ino matches Lookup Ino, and RemoveShare + AddShare under same alias replaces child inode cleanly.
	rdStream, rdErrno := hub.Readdir(ctx)
	if rdErrno != 0 {
		t.Fatalf("hub.Readdir: %v", rdErrno)
	}
	var readdirIno uint64
	for rdStream.HasNext() {
		de, nextErr := rdStream.Next()
		if nextErr != 0 {
			t.Fatalf("rdStream.Next: %v", nextErr)
		}
		if de.Name == "repo" {
			readdirIno = de.Ino
		}
	}
	var eOut fuse.EntryOut
	repoIno, lErrno := hub.Lookup(ctx, "repo", &eOut)
	if lErrno != 0 {
		t.Fatalf("hub.Lookup(repo): %v", lErrno)
	}
	if readdirIno != repoIno.StableAttr().Ino {
		t.Errorf("Readdir fallback Ino (%d) != Lookup Ino (%d)", readdirIno, repoIno.StableAttr().Ino)
	}

	// 3. Populate uppercase .GIT and nested sub/.git + sub/.gitignore in child inode tree, then downgrade to VCSMask.
	hub.mounted.Store(true)
	repoRoot := repoIno.Operations().(*filteredNode)
	upperGitIno, lErrno := repoRoot.Lookup(ctx, ".GIT", &eOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(.GIT): %v", lErrno)
	}
	repoRoot.AddChild(".GIT", upperGitIno, true)
	subIno, lErrno := repoRoot.Lookup(ctx, "sub", &eOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(sub): %v", lErrno)
	}
	repoRoot.AddChild("sub", subIno, true)
	subNode := subIno.Operations().(*filteredNode)
	nestedGitIno, lErrno := subNode.Lookup(ctx, ".git", &eOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(sub/.git): %v", lErrno)
	}
	subNode.AddChild(".git", nestedGitIno, true)
	nestedIgnoreIno, lErrno := subNode.Lookup(ctx, ".gitignore", &eOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(sub/.gitignore): %v", lErrno)
	}
	subNode.AddChild(".gitignore", nestedIgnoreIno, true)

	vcsMask := config.VCSMask
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, true); err != nil {
		t.Fatalf("SetHubShare(VCSMask): %v", err)
	}
	if repoIno.GetChild(".GIT") != nil {
		t.Error("expected invalidateSlotKernelCache to remove uppercase .GIT child inode")
	}
	if subIno.GetChild(".git") != nil || subIno.GetChild(".gitignore") != nil {
		t.Error("expected invalidateSlotKernelCache to remove nested sub/.git and sub/.gitignore child inodes")
	}

	// 4. FilteredNode Link, Unlink, Rmdir, Setattr truncate, xattr round-trip, and revoked safeFile methods.
	fileIno, lErrno := repoRoot.Lookup(ctx, "file.txt", &eOut)
	if lErrno != 0 {
		t.Fatalf("Lookup(file.txt): %v", lErrno)
	}
	repoRoot.AddChild("file.txt", fileIno, true)
	fileNode := fileIno.Operations().(*filteredNode)

	linkedIno, lkErrno := repoRoot.Link(ctx, fileNode, "linked.txt", &eOut)
	if lkErrno != 0 || linkedIno == nil {
		t.Fatalf("repoRoot.Link(linked.txt) = %v", lkErrno)
	}
	repoRoot.AddChild("linked.txt", linkedIno, true)
	if uErrno := repoRoot.Unlink(ctx, "linked.txt"); uErrno != 0 {
		t.Errorf("repoRoot.Unlink(linked.txt) = %v, want 0", uErrno)
	}
	if _, mkErrno := repoRoot.Mkdir(ctx, "emptydir", 0o755, &eOut); mkErrno != 0 {
		t.Fatalf("repoRoot.Mkdir(emptydir) = %v", mkErrno)
	}
	if rmErrno := repoRoot.Rmdir(ctx, "emptydir"); rmErrno != 0 {
		t.Errorf("repoRoot.Rmdir(emptydir) = %v, want 0", rmErrno)
	}

	// Path-based Setattr truncate on file, EISDIR on directory truncate, and guest 1000:1000 Chown no-op.
	var aOut fuse.AttrOut
	truncIn := fuse.SetAttrIn{}
	truncIn.Valid = fuse.FATTR_SIZE | fuse.FATTR_UID | fuse.FATTR_GID
	truncIn.Size = 5
	truncIn.Uid = config.GuestUID
	truncIn.Gid = config.GuestGID
	if sErrno := fileNode.Setattr(ctx, nil, &truncIn, &aOut); sErrno != 0 || aOut.Size != 5 {
		t.Errorf("fileNode.Setattr(truncate=5) = (%v, size=%d), want (0, 5)", sErrno, aOut.Size)
	}
	if sErrno := repoRoot.Setattr(ctx, nil, &truncIn, &aOut); sErrno != syscall.EISDIR {
		t.Errorf("repoRoot.Setattr(FATTR_SIZE on dir) = %v, want EISDIR", sErrno)
	}

	// Allowed user.custom xattr round-trip (Setxattr -> Getxattr -> Listxattr size/ERANGE/copy -> Removexattr).
	xErr := fileNode.Setxattr(ctx, "user.custom", []byte("hello"), 0)
	if xErr == 0 {
		gotBuf := make([]byte, 16)
		nX, gErr := fileNode.Getxattr(ctx, "user.custom", gotBuf)
		if gErr != 0 || string(gotBuf[:nX]) != "hello" {
			t.Errorf("fileNode.Getxattr(user.custom) = (%q, %v)", string(gotBuf[:nX]), gErr)
		}
		sz, lErr := fileNode.Listxattr(ctx, nil)
		if lErr != 0 || sz == 0 {
			t.Errorf("fileNode.Listxattr(nil) = (%d, %v)", sz, lErr)
		}
		if _, rErr := fileNode.Listxattr(ctx, make([]byte, 2)); rErr != syscall.ERANGE {
			t.Errorf("fileNode.Listxattr(small buf) = %v, want ERANGE", rErr)
		}
		fullBuf := make([]byte, sz)
		if _, lErr := fileNode.Listxattr(ctx, fullBuf); lErr != 0 || !strings.Contains(string(fullBuf), "user.custom") {
			t.Errorf("fileNode.Listxattr(fullBuf) = (%q, %v)", string(fullBuf), lErr)
		}
		if rmX := fileNode.Removexattr(ctx, "user.custom"); rmX != 0 {
			t.Errorf("fileNode.Removexattr(user.custom) = %v", rmX)
		}
	} else if xErr != syscall.EOPNOTSUPP && xErr != unix.ENOTSUP {
		t.Errorf("fileNode.Setxattr(user.custom) = %v", xErr)
	}

	// Revoked safeFile returns 0 on Flush and ESTALE on Fsync, Lseek, Getlk, Setlk, Setlkw, Getattr, Setattr, Allocate.
	rwFH, _, oErr := fileNode.Open(ctx, syscall.O_RDWR)
	if oErr != 0 {
		t.Fatalf("fileNode.Open(O_RDWR): %v", oErr)
	}
	sf := rwFH.(*safeFile)
	sf.revoke(syscall.ESTALE)
	if errNo := sf.Flush(ctx); errNo != 0 {
		t.Errorf("revoked sf.Flush = %v, want 0", errNo)
	}
	if errNo := sf.Fsync(ctx, 0); errNo != syscall.ESTALE {
		t.Errorf("revoked sf.Fsync = %v, want ESTALE", errNo)
	}
	if _, errNo := sf.Lseek(ctx, 0, 0); errNo != syscall.ESTALE {
		t.Errorf("revoked sf.Lseek = %v, want ESTALE", errNo)
	}
	var lk fuse.FileLock
	if errNo := sf.Getlk(ctx, 1, &lk, 0, &lk); errNo != syscall.ESTALE {
		t.Errorf("revoked sf.Getlk = %v, want ESTALE", errNo)
	}
	if errNo := sf.Setlk(ctx, 1, &lk, 0); errNo != syscall.ESTALE {
		t.Errorf("revoked sf.Setlk = %v, want ESTALE", errNo)
	}
	if errNo := sf.Setlkw(ctx, 1, &lk, 0); errNo != syscall.ESTALE {
		t.Errorf("revoked sf.Setlkw = %v, want ESTALE", errNo)
	}
	if errNo := sf.Getattr(ctx, &aOut); errNo != syscall.ESTALE {
		t.Errorf("revoked sf.Getattr = %v, want ESTALE", errNo)
	}
	if errNo := sf.Setattr(ctx, &truncIn, &aOut); errNo != syscall.ESTALE {
		t.Errorf("revoked sf.Setattr = %v, want ESTALE", errNo)
	}
	if errNo := sf.Allocate(ctx, 0, 16, 0); errNo != syscall.ESTALE {
		t.Errorf("revoked sf.Allocate = %v, want ESTALE", errNo)
	}
	releaseIgnoreErr(ctx, sf)

	// Read-only share rejects Rename, Unlink, Rmdir, and Link with EROFS.
	roTrue := true
	if _, err := SetHubShare(sockPath, "repo", &roTrue, nil, true); err != nil {
		t.Fatal(err)
	}
	if errNo := repoRoot.Rename(ctx, "file.txt", repoRoot, "file2.txt", 0); errNo != syscall.EROFS {
		t.Errorf("RO Rename = %v, want EROFS", errNo)
	}
	if errNo := repoRoot.Unlink(ctx, "file.txt"); errNo != syscall.EROFS {
		t.Errorf("RO Unlink = %v, want EROFS", errNo)
	}
	if errNo := repoRoot.Rmdir(ctx, "sub"); errNo != syscall.EROFS {
		t.Errorf("RO Rmdir = %v, want EROFS", errNo)
	}

	// RemoveShare + AddShare under the same alias "repo" attaches a fresh generation inode.
	if err := RemoveHubShare(sockPath, "repo", true); err != nil {
		t.Fatalf("RemoveHubShare(repo): %v", err)
	}
	if _, err := AddHubShare(sockPath, HubShareConfig{GuestName: "repo", HostPath: repoDir2, ReadOnly: true, VCSPolicy: config.VCSMask}); err != nil {
		t.Fatalf("AddHubShare(repo -> repoDir2): %v", err)
	}
	newRepoIno, lErrno := hub.Lookup(ctx, "repo", &eOut)
	if lErrno != 0 || newRepoIno == repoIno {
		t.Errorf("expected new generation inode after Remove+Add under same alias, err=%v same=%v", lErrno, newRepoIno == repoIno)
	}

	// 5. decodeHubBootstrapSpec, writePIDFileNoFollow, and RunMain flag validation.
	specPath := filepath.Join(base, "spec.json")
	validSpecJSON := `{"home_real":"/home/u","data_dir":"/home/u/d","msb_home":"/home/u/m","allow_outside_home":false,"map_guest_ids":true,"guest_uid":0,"guest_gid":0,"shares":[]}`
	if err := os.WriteFile(specPath, []byte(validSpecJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeHubBootstrapSpec("/mnt/ws", "/mnt/ws.sock", -1, specPath)
	if err != nil {
		t.Fatalf("decodeHubBootstrapSpec(file): %v", err)
	}
	if decoded.GuestUID != 0 || decoded.GuestGID != 0 || decoded.AllowOutsideHome || decoded.MSBHome != "/home/u/m" {
		t.Errorf("unexpected decoded spec (GuestUID=0 must not be clobbered): %+v", decoded)
	}

	prPipe, pwPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pwPipe.Write([]byte(validSpecJSON)); err != nil {
		t.Fatal(err)
	}
	if err := pwPipe.Close(); err != nil {
		t.Fatal(err)
	}
	dupSpecFD, err := unix.Dup(int(prPipe.Fd()))
	if err != nil {
		closeIgnoreErr(prPipe)
		t.Fatal(err)
	}
	closeIgnoreErr(prPipe)
	if _, err := decodeHubBootstrapSpec("/mnt/ws", "/mnt/ws.sock", dupSpecFD, ""); err != nil {
		t.Errorf("decodeHubBootstrapSpec(pipe fd) failed: %v", err)
	}

	symSpec := filepath.Join(base, "sym-spec.json")
	if err := os.Symlink(specPath, symSpec); err != nil {
		t.Fatal(err)
	}
	bigSpec := filepath.Join(base, "big-spec.json")
	if err := os.WriteFile(bigSpec, bytes.Repeat([]byte(" "), maxHubControlBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}
	badJSONSpec := filepath.Join(base, "bad.json")
	if err := os.WriteFile(badJSONSpec, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, badCase := range []struct {
		mnt  string
		sock string
		fd   int
		file string
	}{
		{"", "/mnt/s", -1, ""},
		{"/mnt/w", "", -1, ""},
		{"/mnt/w", "/mnt/s", 3, specPath},
		{"/mnt/w", "/mnt/s", 0, ""},
		{"/mnt/w", "/mnt/s", 2, ""},
		{"/mnt/w", "/mnt/s", -1, symSpec},
		{"/mnt/w", "/mnt/s", -1, base},
		{"/mnt/w", "/mnt/s", -1, bigSpec},
		{"/mnt/w", "/mnt/s", -1, badJSONSpec},
	} {
		if _, err := decodeHubBootstrapSpec(badCase.mnt, badCase.sock, badCase.fd, badCase.file); err == nil {
			t.Errorf("expected decodeHubBootstrapSpec(%+v) to fail", badCase)
		}
	}

	if rc := RunMain([]string{"-hub", "-mnt", base}); rc != 2 {
		t.Errorf("RunMain(-hub missing -sock) = %d, want 2", rc)
	}
	if rc := RunMain([]string{"-hub", "-mnt", base, "-sock", filepath.Join(base, "x.sock"), "unexpected-arg"}); rc != 2 {
		t.Errorf("RunMain(positional arg) = %d, want 2", rc)
	}
	if rc := RunMain([]string{"-hub", "-mnt", base, "-sock", filepath.Join(base, "x.sock"), "-spec-fd", "3", "-spec", specPath}); rc != 2 {
		t.Errorf("RunMain(-hub both -spec-fd and -spec) = %d, want 2", rc)
	}
	if strconv.IntSize >= 64 {
		overU32 := strconv.FormatUint(uint64(math.MaxUint32)+1, 10)
		if rc := RunMain([]string{"-src", base, "-mnt", base, "-guest-uid", overU32}); rc != 2 {
			t.Errorf("RunMain(guest-uid > uint32) = %d, want 2", rc)
		}
		if rc := RunMain([]string{"-src", base, "-mnt", base, "-guest-gid", overU32}); rc != 2 {
			t.Errorf("RunMain(guest-gid > uint32) = %d, want 2", rc)
		}
	}
	if rc := RunMain([]string{"-hub", "-mnt", base, "-sock", filepath.Join(base, "x.sock"), "-spec", symSpec}); rc != 1 {
		t.Errorf("RunMain(symlink -spec) = %d, want 1", rc)
	}

	symPID := filepath.Join(base, "sym.pid")
	if err := os.Symlink(filepath.Join(base, "target.pid"), symPID); err != nil {
		t.Fatal(err)
	}
	if err := writePIDFileNoFollow(symPID, 1234); err == nil {
		t.Error("expected writePIDFileNoFollow to reject symlinked pidfile")
	}
}

func TestLiveKernelFUSEConfinementAndOnAddFailClosed(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	badFile := filepath.Join(base, "vanishing.txt")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badFile, []byte("init\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. OnAdd fails closed when a single-file share was replaced on disk before mount.
	hubOnAdd, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "vanishing.txt", HostPath: badFile, ReadOnly: false, VCSPolicy: config.VCSMask},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer hubOnAdd.CloseAll()
	if err := os.Remove(badFile); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(badFile, 0o700); err != nil {
		t.Fatal(err)
	}
	initTestNodeFS(hubOnAdd)
	if len(hubOnAdd.listShares()) != 0 {
		t.Errorf("expected OnAdd to revoke and remove corrupted file share, got %+v", hubOnAdd.listShares())
	}

	// 2. Live kernel FUSE integration test for VCS config protection, symlink renames, and FIFOs when /dev/fuse is available.
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skipf("/dev/fuse unavailable: %v", err)
	}
	repoDir := filepath.Join(base, "live-repo")
	mntDir := filepath.Join(base, "live-mnt")
	sockPath := filepath.Join(base, "live-sock", "ws.sock")
	for _, d := range []string{
		filepath.Join(repoDir, ".git", "hooks"),
		filepath.Join(repoDir, ".git", "modules"),
		filepath.Join(repoDir, "a", "b", "c"),
		filepath.Join(repoDir, "stage", "hooks"),
		mntDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, wf := range []struct {
		path string
		data string
		mode os.FileMode
	}{
		{filepath.Join(repoDir, "main.go"), "package main\n", 0o644},
		{filepath.Join(repoDir, ".git", "config"), "[core]\n", 0o644},
		{filepath.Join(repoDir, ".git", "HEAD"), "ref: refs/heads/main\n", 0o644},
		{filepath.Join(repoDir, "stage", "hooks", "pre-commit"), "#!/bin/sh\nid\n", 0o755},
	} {
		if err := os.WriteFile(wf.path, []byte(wf.data), wf.mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(repoDir, "live.fifo"), 0o600); err != nil {
		t.Fatal(err)
	}

	hub, server, ln, mErr := mountWorkspaceHubWithOptions(mntDir, sockPath, []HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if mErr != nil {
		t.Skipf("live FUSE mount unavailable: %v", mErr)
	}
	defer func() {
		closeIgnoreErr(ln)
		unmountIgnoreErr(server)
		server.Wait()
		hub.CloseAll()
	}()

	mountedRepo := filepath.Join(mntDir, "repo")

	// Writing .git/config fails with EPERM under :vcs, while writing .git/HEAD succeeds.
	if err := os.WriteFile(filepath.Join(mountedRepo, ".git", "config"), []byte("evil\n"), 0o644); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live WriteFile(.git/config) = %v, want EPERM", err)
	}
	if err := os.WriteFile(filepath.Join(mountedRepo, ".git", "HEAD"), []byte("ref: refs/heads/dev\n"), 0o644); err != nil {
		t.Errorf("live WriteFile(.git/HEAD) = %v, want nil", err)
	}
	if err := os.Rename(filepath.Join(mountedRepo, "stage"), filepath.Join(mountedRepo, ".git", "modules", "planted")); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live subtree Rename(stage -> .git/modules/planted) = %v, want EPERM", err)
	}

	// Symlink valid at depth 3 cannot be renamed to depth 0 through live FUSE.
	deepSym := filepath.Join(mountedRepo, "a", "b", "c", "esc")
	if err := os.Symlink("../../../main.go", deepSym); err != nil {
		t.Fatalf("live Symlink(deepSym): %v", err)
	}
	if err := os.Rename(deepSym, filepath.Join(mountedRepo, "esc")); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live Rename(a/b/c/esc -> esc) = %v, want EPERM", err)
	}

	// Setattr and Setxattr on FIFO fail with EPERM, and a regular->FIFO swap on Open fails without blocking.
	if err := os.Chmod(filepath.Join(mountedRepo, "live.fifo"), 0o644); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live Chmod(live.fifo) = %v, want EPERM", err)
	}
	if err := unix.Setxattr(filepath.Join(mountedRepo, "live.fifo"), "user.tag", []byte("1"), 0); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live Setxattr(live.fifo) = %v, want EPERM", err)
	}

	raceHost := filepath.Join(repoDir, "race.txt")
	raceMnt := filepath.Join(mountedRepo, "race.txt")
	if err := os.WriteFile(raceHost, []byte("reg\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(raceMnt); err != nil {
		t.Fatalf("live Stat(race.txt): %v", err)
	}
	if err := os.Remove(raceHost); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(raceHost, 0o600); err != nil {
		t.Fatal(err)
	}
	fifoDone := make(chan error, 1)
	go func() {
		f, oErr := os.Open(raceMnt)
		closeIgnoreErr(f)
		fifoDone <- oErr
	}()
	select {
	case oErr := <-fifoDone:
		if !errors.Is(oErr, syscall.EPERM) {
			t.Errorf("live Open(swapped FIFO) = %v, want EPERM", oErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("live Open(swapped FIFO) hung FUSE worker")
	}

	// .git/config.worktree and .git/modules/objects/config fail with EPERM through live FUSE.
	if err := os.WriteFile(filepath.Join(mountedRepo, ".git", "config.worktree"), []byte("evil\n"), 0o644); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live WriteFile(.git/config.worktree) = %v, want EPERM", err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".git", "modules", "objects"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mountedRepo, ".git", "modules", "objects", "config"), []byte("evil\n"), 0o644); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live WriteFile(.git/modules/objects/config) = %v, want EPERM", err)
	}
	// Mkdir of top-level VCS admin directory fails with EPERM under :vcs.
	if err := os.Mkdir(filepath.Join(mountedRepo, ".jj"), 0o755); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live Mkdir(.jj) under :vcs = %v, want EPERM", err)
	}

	// Live FUSE rejects cross-boundary hardlinks and multi-link renames,
	// allows same-boundary hardlinks, and promotes open descriptors on single-link directory Rename.
	vcsHooks := config.VCSAllowHooks
	vcsAllow := config.VCSAllow
	vcsMask := config.VCSMask
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsHooks, true); err != nil {
		t.Fatalf("live SetHubShare(vcs-hooks): %v", err)
	}
	linkSrcMnt := filepath.Join(mountedRepo, "linksrc.txt")
	linkAliasMnt := filepath.Join(mountedRepo, "linkalias.txt")
	linkHookMnt := filepath.Join(mountedRepo, ".git", "hooks", "post-commit")
	if err := os.WriteFile(linkSrcMnt, []byte("v1\n"), 0o755); err != nil {
		t.Fatalf("live WriteFile(linksrc.txt): %v", err)
	}
	if err := os.Link(linkSrcMnt, linkHookMnt); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live Link(linksrc.txt -> .git/hooks/post-commit) = %v, want EPERM", err)
	}
	if err := os.Link(filepath.Join(mountedRepo, ".git", "HEAD"), filepath.Join(mountedRepo, "head_outside.txt")); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live Link(.git/HEAD -> head_outside.txt) = %v, want EPERM", err)
	}
	if err := os.Link(linkSrcMnt, linkAliasMnt); err != nil {
		t.Fatalf("live same-boundary Link(linksrc.txt -> linkalias.txt): %v", err)
	}
	if err := os.Rename(linkAliasMnt, linkHookMnt); !errors.Is(err, syscall.EPERM) {
		t.Errorf("live Rename(multi-link linkalias.txt -> .git/hooks/post-commit) = %v, want EPERM", err)
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, false); err != nil {
		t.Fatalf("live SetHubShare(vcs): %v", err)
	}

	moveStageMnt := filepath.Join(mountedRepo, "movestage")
	if err := os.MkdirAll(moveStageMnt, 0o755); err != nil {
		t.Fatal(err)
	}
	stageRefF, err := os.OpenFile(filepath.Join(moveStageMnt, "custom_ref"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatalf("live OpenFile(movestage/custom_ref): %v", err)
	}
	if err := os.Rename(moveStageMnt, filepath.Join(mountedRepo, ".git", "moved_refs")); err != nil {
		closeIgnoreErr(stageRefF)
		t.Fatalf("live Rename(movestage -> .git/moved_refs): %v", err)
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, false); err == nil {
		t.Error("live SetHubShare(mask) without force succeeded despite moved open VCS handle")
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, true); err != nil {
		t.Fatalf("live SetHubShare(mask, force): %v", err)
	}
	if _, wErr := stageRefF.Write([]byte("after-mask\n")); !errors.Is(wErr, syscall.ESTALE) {
		t.Errorf("live Write on moved VCS handle after mask downgrade = %v, want ESTALE", wErr)
	}
	closeIgnoreErr(stageRefF)
}

// TestLinkAndDirectoryRenameHandlePromotion checks cross-boundary hardlink and multi-link
// rename rejection alongside open-FD and filteredDir promotion across subtree renames and RENAME_EXCHANGE.
func TestLinkAndDirectoryRenameHandlePromotion(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "repo")
	for _, d := range []string{
		dataDir,
		filepath.Join(repoDir, ".git", "hooks"),
		filepath.Join(repoDir, "staging", "sub"),
		filepath.Join(repoDir, "multidir"),
		filepath.Join(repoDir, "exch_plain"),
		filepath.Join(repoDir, ".git", "exch_vcs"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, wf := range []struct {
		path string
		data string
		mode os.FileMode
	}{
		{filepath.Join(repoDir, "normal.txt"), "v1\n", 0o755},
		{filepath.Join(repoDir, ".git", "HEAD"), "ref: refs/heads/main\n", 0o644},
		{filepath.Join(repoDir, ".git", "hooks", "h1"), "#!/bin/sh\n", 0o755},
		{filepath.Join(repoDir, "staging", "sub", "pre-commit"), "#!/bin/sh\n", 0o755},
		{filepath.Join(repoDir, "multidir", "linked.txt"), "shared\n", 0o644},
		{filepath.Join(repoDir, "exch_plain", "item.txt"), "plain\n", 0o644},
		{filepath.Join(repoDir, ".git", "exch_vcs", "meta.txt"), "meta\n", 0o644},
	} {
		if err := os.WriteFile(wf.path, []byte(wf.data), wf.mode); err != nil {
			t.Fatal(err)
		}
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllowHooks},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	sockPath := filepath.Join(base, "ws.sock")
	ln, err := listenVerifiedUnixSocket(sockPath, hub)
	if err != nil {
		t.Fatalf("listenVerifiedUnixSocket: %v", err)
	}
	defer closeIgnoreErr(ln)

	slot := hub.slots["repo"]
	repoRoot := buildRootFilteredNode(slot.root, slot)
	initTestNodeFS(repoRoot)

	lookupAttach := func(parent *filteredNode, parts ...string) *filteredNode {
		cur := parent
		for _, p := range parts {
			var eOut fuse.EntryOut
			ino, errNo := cur.Lookup(ctx, p, &eOut)
			if errNo != 0 {
				t.Fatalf("Lookup(%q): %v", p, errNo)
			}
			cur.AddChild(p, ino, true)
			cur = ino.Operations().(*filteredNode)
		}
		return cur
	}

	// 1. Cross-boundary hardlinks fail with EPERM, same-boundary hardlinks succeed,
	// and cross-boundary Rename (direct, subtree, and RENAME_EXCHANGE) of multi-link files fails with EPERM.
	normalNode := lookupAttach(repoRoot, "normal.txt")
	gitNode := lookupAttach(repoRoot, ".git")
	headNode := lookupAttach(gitNode, "HEAD")
	hooksNode := lookupAttach(gitNode, "hooks")
	hookH1Node := lookupAttach(hooksNode, "h1")
	multiChildNode := lookupAttach(repoRoot, "multidir", "linked.txt")

	var eOut fuse.EntryOut
	if _, lErr := hooksNode.Link(ctx, normalNode, "pre-commit", &eOut); lErr != syscall.EPERM {
		t.Errorf("Link(normal.txt -> .git/hooks/pre-commit) = %v, want EPERM", lErr)
	}
	if _, lErr := gitNode.Link(ctx, normalNode, "HEAD_link", &eOut); lErr != syscall.EPERM {
		t.Errorf("Link(normal.txt -> .git/HEAD_link) = %v, want EPERM", lErr)
	}
	if _, lErr := repoRoot.Link(ctx, headNode, "head_outside.txt", &eOut); lErr != syscall.EPERM {
		t.Errorf("Link(.git/HEAD -> head_outside.txt) = %v, want EPERM", lErr)
	}
	if _, lErr := repoRoot.Link(ctx, hookH1Node, "hook_outside.txt", &eOut); lErr != syscall.EPERM {
		t.Errorf("Link(.git/hooks/h1 -> hook_outside.txt) = %v, want EPERM", lErr)
	}
	if _, lErr := hooksNode.Link(ctx, headNode, "from_head", &eOut); lErr != syscall.EPERM {
		t.Errorf("Link(.git/HEAD -> .git/hooks/from_head) = %v, want EPERM", lErr)
	}
	if _, lErr := gitNode.Link(ctx, hookH1Node, "from_hook", &eOut); lErr != syscall.EPERM {
		t.Errorf("Link(.git/hooks/h1 -> .git/from_hook) = %v, want EPERM", lErr)
	}

	// Same-boundary hardlinks succeed within workspace, within .git, and within .git/hooks.
	if _, lErr := repoRoot.Link(ctx, normalNode, "normal_alias.txt", &eOut); lErr != 0 {
		t.Fatalf("same-boundary Link(normal.txt -> normal_alias.txt): %v", lErr)
	}
	if _, lErr := gitNode.Link(ctx, headNode, "ORIG_HEAD", &eOut); lErr != 0 {
		t.Fatalf("same-boundary Link(.git/HEAD -> .git/ORIG_HEAD): %v", lErr)
	}
	hookFH, _, oErr := hookH1Node.Open(ctx, syscall.O_RDWR)
	if oErr != 0 {
		t.Fatalf("hookH1Node.Open(O_RDWR): %v", oErr)
	}
	hookSF := hookFH.(*safeFile)
	if _, lErr := hooksNode.Link(ctx, hookH1Node, "h2", &eOut); lErr != 0 {
		t.Fatalf("same-boundary Link(.git/hooks/h1 -> .git/hooks/h2): %v", lErr)
	}

	// Multi-link files cannot cross VCS or hook boundaries via Rename, subtree Rename, or RENAME_EXCHANGE.
	if rErr := repoRoot.Rename(ctx, "normal_alias.txt", hooksNode, "pre-commit", 0); rErr != syscall.EPERM {
		t.Errorf("Rename(multi-link normal_alias.txt -> .git/hooks/pre-commit) = %v, want EPERM", rErr)
	}
	if rErr := repoRoot.Rename(ctx, "normal_alias.txt", gitNode, "HEAD_alias", 0); rErr != syscall.EPERM {
		t.Errorf("Rename(multi-link normal_alias.txt -> .git/HEAD_alias) = %v, want EPERM", rErr)
	}
	if rErr := gitNode.Rename(ctx, "ORIG_HEAD", repoRoot, "escaped_head.txt", 0); rErr != syscall.EPERM {
		t.Errorf("Rename(multi-link .git/ORIG_HEAD -> escaped_head.txt) = %v, want EPERM", rErr)
	}
	if rErr := repoRoot.Rename(ctx, "normal_alias.txt", gitNode, "HEAD", unix.RENAME_EXCHANGE); rErr != syscall.EPERM {
		t.Errorf("Rename(RENAME_EXCHANGE multi-link src -> .git/HEAD) = %v, want EPERM", rErr)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "single_out.txt"), []byte("s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rErr := repoRoot.Rename(ctx, "single_out.txt", gitNode, "ORIG_HEAD", unix.RENAME_EXCHANGE); rErr != syscall.EPERM {
		t.Errorf("Rename(RENAME_EXCHANGE single src <-> multi-link .git/ORIG_HEAD) = %v, want EPERM", rErr)
	}
	if _, lErr := repoRoot.Link(ctx, multiChildNode, "outside_keep.txt", &eOut); lErr != 0 {
		t.Fatalf("Link(multidir/linked.txt -> outside_keep.txt): %v", lErr)
	}
	if rErr := repoRoot.Rename(ctx, "multidir", hooksNode, "planted_multi", 0); rErr != syscall.EPERM {
		t.Errorf("subtree Rename(multidir with Nlink=2 -> .git/hooks/planted_multi) = %v, want EPERM", rErr)
	}

	vcsAllow := config.VCSAllow
	vcsHooks := config.VCSAllowHooks
	vcsMask := config.VCSMask

	// Same-boundary linked hook handle still blocks downgrade without force and revokes with force.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, false); err == nil || !strings.Contains(err.Error(), "open writable") {
		t.Fatalf("expected downgrade without force to fail on open hook handle, got %v", err)
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, true); err != nil {
		t.Fatalf("SetHubShare(vcs, force): %v", err)
	}
	if _, wErr := hookSF.Write(ctx, []byte("blocked"), 0); wErr != syscall.EROFS {
		t.Errorf("hookSF.Write after hook downgrade = %v, want EROFS", wErr)
	}
	releaseIgnoreErr(ctx, hookSF)

	// 2. Subtree Rename staging -> .git/hooks/staged promotes descendant safeFile and filteredDir handles.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsHooks, true); err != nil {
		t.Fatal(err)
	}
	gitNode = lookupAttach(repoRoot, ".git")
	hooksNode = lookupAttach(gitNode, "hooks")
	stagingNode := lookupAttach(repoRoot, "staging")
	subFileNode := lookupAttach(stagingNode, "sub", "pre-commit")

	subFH, _, oErr := subFileNode.Open(ctx, syscall.O_RDWR)
	if oErr != 0 {
		t.Fatalf("subFileNode.Open(O_RDWR): %v", oErr)
	}
	subSF := subFH.(*safeFile)

	dirFH, _, dErr := stagingNode.OpendirHandle(ctx, 0)
	if dErr != 0 {
		t.Fatalf("stagingNode.OpendirHandle: %v", dErr)
	}
	stagingDir := dirFH.(*filteredDir)

	if rErr := repoRoot.Rename(ctx, "staging", hooksNode, "staged", 0); rErr != 0 {
		t.Fatalf("Rename(staging -> .git/hooks/staged): %v", rErr)
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, false); err == nil || !strings.Contains(err.Error(), "open writable") {
		t.Fatalf("expected downgrade without force to fail on moved descendant hook handle, got %v", err)
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, true); err != nil {
		t.Fatalf("SetHubShare(vcs, force): %v", err)
	}
	if _, wErr := subSF.Write(ctx, []byte("blocked"), 0); wErr != syscall.EROFS {
		t.Errorf("subSF.Write after hook downgrade = %v, want EROFS", wErr)
	}
	releaseIgnoreErr(ctx, subSF)

	// Downgrade to VCSMask revokes the promoted directory handle on stagingDir.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, true); err != nil {
		t.Fatalf("SetHubShare(mask, force): %v", err)
	}
	if _, rdErr := stagingDir.Readdirent(ctx); rdErr != syscall.ESTALE {
		t.Errorf("stagingDir.Readdirent after mask downgrade = %v, want ESTALE", rdErr)
	}
	stagingDir.Releasedir(ctx, 0)

	// 3. RENAME_EXCHANGE promotes incoming directory descendants entering .git.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsAllow, true); err != nil {
		t.Fatal(err)
	}
	gitNode = lookupAttach(repoRoot, ".git")
	exchPlainItem := lookupAttach(repoRoot, "exch_plain", "item.txt")
	exchFH, _, oErr := exchPlainItem.Open(ctx, syscall.O_RDWR)
	if oErr != 0 {
		t.Fatalf("exchPlainItem.Open(O_RDWR): %v", oErr)
	}
	exchSF := exchFH.(*safeFile)

	exErr := repoRoot.Rename(ctx, "exch_plain", gitNode, "exch_vcs", unix.RENAME_EXCHANGE)
	if exErr == syscall.EINVAL || exErr == syscall.ENOSYS {
		releaseIgnoreErr(ctx, exchSF)
		t.Skipf("RENAME_EXCHANGE unsupported on filesystem: %v", exErr)
	}
	if exErr != 0 {
		releaseIgnoreErr(ctx, exchSF)
		t.Fatalf("Rename(RENAME_EXCHANGE): %v", exErr)
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, false); err == nil {
		t.Error("expected VCSMask downgrade without force to fail after RENAME_EXCHANGE into .git")
	}
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsMask, true); err != nil {
		t.Fatalf("SetHubShare(mask, force): %v", err)
	}
	if _, wErr := exchSF.Write(ctx, []byte("blocked"), 0); wErr != syscall.ESTALE {
		t.Errorf("exchSF.Write after mask downgrade = %v, want ESTALE", wErr)
	}
	releaseIgnoreErr(ctx, exchSF)

	// 4. Concurrent Open/Create and directory Rename under -race.
	if _, err := SetHubShare(sockPath, "repo", nil, &vcsHooks, true); err != nil {
		t.Fatal(err)
	}
	raceDir := filepath.Join(repoDir, "racedir")
	if err := os.MkdirAll(raceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	raceNode := lookupAttach(repoRoot, "racedir")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 15; i++ {
			var ce fuse.EntryOut
			_, fh, _, cErr := raceNode.Create(ctx, fmt.Sprintf("f%d.txt", i), syscall.O_RDWR, 0o644, &ce)
			if cErr == 0 && fh != nil {
				releaseIgnoreErr(ctx, fh.(*safeFile))
			}
		}
	}()
	go func() {
		defer wg.Done()
		// Race probe ignores rename errno while concurrent Create runs.
		_ = repoRoot.Rename(ctx, "racedir", gitNode, "racedir_in_git", 0)
	}()
	wg.Wait()
}

// TestWorktreeConfigAndSubmoduleNamesAndMkdirVCSAllow checks Git worktree and submodule config
// protection, Mkdir under VCSAllow, single-file Setattr nlink checks, and non-blocking FIFO opens.
func TestWorktreeConfigAndSubmoduleNamesAndMkdirVCSAllow(t *testing.T) {
	// 1. Table-driven checks of .git/config.worktree and modules/worktrees named refs/logs/objects.
	cases := []struct {
		rel  string
		want bool
	}{
		{".git/config.worktree", true},
		{".git/worktrees/wt1/config.worktree", true},
		{".git/worktrees/refs/config", true},
		{".git/worktrees/refs/config.worktree", true},
		{".git/worktrees/logs/config", true},
		{".git/worktrees/objects/config", true},
		{".git/modules/objects/config", true},
		{".git/modules/refs/config", true},
		{".git/modules/logs/config", true},
		{".git/modules/objects/commondir", true},
		{".git/modules/objects/refs/heads/config", true},
		{".git/refs/heads/config.worktree", false},
		{".git/logs/refs/heads/config.worktree", false},
	}
	for _, tc := range cases {
		if got := isProtectedVCSHookRelPath(tc.rel); got != tc.want {
			t.Errorf("isProtectedVCSHookRelPath(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}

	// 2. Mkdir of top-level VCS admin directories fails with EPERM under VCSAllow.
	ctx := context.Background()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "repo")
	singleFile := filepath.Join(base, "single.txt")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".git", "refs", "heads"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, existingAdmin := range []string{".bzr", ".sl"} {
		if err := os.MkdirAll(filepath.Join(repoDir, existingAdmin), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singleFile, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
		{GuestName: "single.txt", HostPath: singleFile, ReadOnly: false, VCSPolicy: config.VCSMask},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	slot := hub.slots["repo"]
	repoRoot := buildRootFilteredNode(slot.root, slot)
	initTestNodeFS(repoRoot)

	var eOut fuse.EntryOut
	subIno, errNo := repoRoot.Lookup(ctx, "sub", &eOut)
	if errNo != 0 {
		t.Fatalf("Lookup(sub): %v", errNo)
	}
	repoRoot.AddChild("sub", subIno, true)
	subNode := subIno.Operations().(*filteredNode)

	for _, adminName := range []string{".git", ".jj", ".hg", ".svn", "_darcs", ".pijul", ".fossil-settings", "_fossil_", ".bzr", ".sl"} {
		if _, mErr := repoRoot.Mkdir(ctx, adminName, 0o755, &eOut); mErr != syscall.EPERM {
			t.Errorf("repoRoot.Mkdir(%q) under VCSAllow = %v, want EPERM", adminName, mErr)
		}
		if _, mErr := subNode.Mkdir(ctx, adminName, 0o755, &eOut); mErr != syscall.EPERM {
			t.Errorf("subNode.Mkdir(%q) under VCSAllow = %v, want EPERM", adminName, mErr)
		}
		if uErr := repoRoot.Unlink(ctx, adminName); uErr != syscall.EPERM {
			t.Errorf("repoRoot.Unlink(%q) under VCSAllow = %v, want EPERM", adminName, uErr)
		}
		if rErr := repoRoot.Rmdir(ctx, adminName); rErr != syscall.EPERM {
			t.Errorf("repoRoot.Rmdir(%q) under VCSAllow = %v, want EPERM", adminName, rErr)
		}
		if rnErr := repoRoot.Rename(ctx, adminName, repoRoot, adminName+"-bak", 0); rnErr != syscall.EPERM {
			t.Errorf("repoRoot.Rename(%q) under VCSAllow = %v, want EPERM", adminName, rnErr)
		}
	}
	for _, existingAdmin := range []string{".bzr", ".sl"} {
		if _, lErr := repoRoot.Lookup(ctx, existingAdmin, &eOut); lErr != 0 {
			t.Errorf("Lookup(%q) under VCSAllow = %v, want 0", existingAdmin, lErr)
		}
	}
	if _, mErr := subNode.Mkdir(ctx, "allowed_dir", 0o755, &eOut); mErr != 0 {
		t.Errorf("subNode.Mkdir(allowed_dir) = %v, want 0", mErr)
	}

	// 3. fileShareNode.Setattr rejects path-based mutation when host file gains a second hard link.
	fileSlot := hub.slots["single.txt"]
	fNode := &fileShareNode{slot: fileSlot}
	hardPeer := filepath.Join(base, "single-hard.txt")
	if err := os.Link(singleFile, hardPeer); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	var setIn fuse.SetAttrIn
	setIn.Valid = fuse.FATTR_SIZE
	setIn.Size = 0
	var aOut fuse.AttrOut
	if sErr := fNode.Setattr(ctx, nil, &setIn, &aOut); sErr != syscall.EPERM {
		t.Errorf("fileShareNode.Setattr with Nlink=2 = %v, want EPERM", sErr)
	}
	if err := os.Remove(hardPeer); err != nil {
		t.Fatal(err)
	}
	if sErr := fNode.Setattr(ctx, nil, &setIn, &aOut); sErr != 0 {
		t.Errorf("fileShareNode.Setattr with Nlink=1 = %v, want 0", sErr)
	}

	// 4. FIFO paths do not block decodeHubBootstrapSpec or appendDaemonStderr.
	fifoPath := filepath.Join(base, "spec.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	done := make(chan error, 2)
	go func() {
		_, dErr := decodeHubBootstrapSpec(filepath.Join(base, "mnt"), filepath.Join(base, "ws.sock"), -1, fifoPath)
		done <- dErr
	}()
	select {
	case dErr := <-done:
		if dErr == nil || !strings.Contains(dErr.Error(), "refusing non-regular hub spec file") {
			t.Errorf("decodeHubBootstrapSpec(FIFO) = %v, want non-regular error", dErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("decodeHubBootstrapSpec blocked on FIFO")
	}

	go func() {
		done <- appendDaemonStderr(errors.New("boot failed"), fifoPath)
	}()
	select {
	case aErr := <-done:
		if aErr == nil || aErr.Error() != "boot failed" {
			t.Errorf("appendDaemonStderr(FIFO) = %v, want 'boot failed'", aErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("appendDaemonStderr blocked on FIFO")
	}
}

func TestHubAbsolutePathDataDirFallbackAndNilHub(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	envDataDir := filepath.Join(base, "env-agbox-data")
	repoDir := filepath.Join(base, "repo")
	for _, d := range []string{envDataDir, repoDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Empty opts.DataDir falls back to AGBOX_DATA_DIR and blocks sharing paths inside it.
	t.Setenv("AGBOX_DATA_DIR", envDataDir)
	hub, err := NewWorkspaceHubWithOptions(nil, HubOptions{HomeReal: base})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()

	if hub.dataDir != envDataDir {
		t.Errorf("hub.dataDir = %q, want %q", hub.dataDir, envDataDir)
	}
	if _, err := hub.addShare(HubShareConfig{GuestName: "data", HostPath: envDataDir, ReadOnly: true, VCSPolicy: config.VCSMask}); err == nil {
		t.Error("expected AGBOX_DATA_DIR fallback path to be blocked")
	}

	// Relative host paths fail in validateAndPrepareSlot.
	t.Chdir(base)
	for _, relPath := range []string{"", ".", "./repo", "repo"} {
		if _, err := hub.addShare(HubShareConfig{GuestName: "rel", HostPath: relPath, ReadOnly: true, VCSPolicy: config.VCSMask}); err == nil {
			t.Errorf("expected relative HostPath %q to fail in WorkspaceHub", relPath)
		}
	}

	// ServeControlSocket rejects nil hub cleanly without creating a socket.
	nilSock := filepath.Join(base, "nil.sock")
	if ln, err := ServeControlSocket(nilSock, nil); err == nil {
		closeIgnoreErr(ln)
		t.Fatal("expected ServeControlSocket with nil hub to fail")
	}
	if _, err := os.Lstat(nilSock); !os.IsNotExist(err) {
		t.Errorf("expected no socket created on nil hub error, stat err = %v", err)
	}

	// buildRootFilteredNode tolerates nil slot without panicking.
	pr, _, err := newPinnedRoot(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	nilSlotRoot := buildRootFilteredNode(pr, nil)
	if nilSlotRoot == nil || !nilSlotRoot.isRoot {
		t.Errorf("buildRootFilteredNode with nil slot returned unexpected root: %+v", nilSlotRoot)
	}
}

func TestNestedSubmoduleAndNonColocatedJJProtection(t *testing.T) {
	cases := []struct {
		rel  string
		want bool
	}{
		// Nested submodule directories named refs, objects, or logs must stay protected.
		{".git/modules/vendor/refs/config", true},
		{".git/modules/pkg/objects/config", true},
		{".git/modules/src/logs/config", true},
		{".git/modules/vendor/refs/config.worktree", true},
		{".git/modules/vendor/refs/commondir", true},
		{".git/modules/vendor/refs/gitdir", true},
		{".git/modules/logs/refs/config", true},
		{".git/modules/refs/heads/config", true},
		{".git/modules/a/refs/heads/config.worktree", true},
		{".git/modules/objects/00/commondir", true},
		{".git/modules/a/objects/00/gitdir", true},
		{".git/modules/a/objects/info/config", true},
		{".git/modules/logs/refs/heads/config", true},
		// Files directly under refs/, logs/, or objects/ stay protected.
		{".git/refs/config", true},
		{".git/logs/config", true},
		{".git/objects/config", true},
		// Actual Git data subpaths remain writable for branches and objects.
		{".git/refs/heads/config", false},
		{".git/refs/heads/config.worktree", false},
		{".git/refs/tags/config", false},
		{".git/refs/tags/commondir", false},
		{".git/refs/remotes/origin/config", false},
		{".git/refs/notes/config", false},
		{".git/refs/replace/config", false},
		{".git/refs/bisect/config", false},
		{".git/logs/refs/heads/config", false},
		{".git/logs/refs/heads/gitdir", false},
		{"subrepo/.git/refs/heads/config", false},
		{"subrepo/.git/logs/refs/heads/config", false},
		// Config files inside objects/ or submodule refs/ stay protected.
		{".git/objects/00/config", true},
		{".git/objects/pack/config", true},
		{".git/objects/info/config", true},
		{".git/objects/ab/config", true},
		{".git/modules/vendor/refs/heads/config", true},
		// Non-colocated Jujutsu Git metadata and git_target pointer stay protected.
		{".jj/repo/store/git_target", true},
		{".jj/repo/store/GIT_TARGET", true},
		{".jj/repo/store/git/config", true},
		{".jj/repo/store/git/config.worktree", true},
		{".jj/repo/store/git/commondir", true},
		{".jj/repo/store/git/gitdir", true},
		{".jj/repo/store/git/hooks/pre-commit", true},
		{".jj/repo/store/git/modules/vendor/refs/config", true},
		{".jj/repo/store/git/modules/refs/heads/config", true},
		{".jj/repo/store/git/modules/git/refs/heads/commondir", true},
		{".jj/repo/store/git/modules/a/objects/info/gitdir", true},
		{".jj/repo/store/git/refs/heads/config", false},
		{".jj/repo/store/git/logs/refs/heads/config", false},
		{".jj/repo/op_store/config", false},
		{".jj/repo/op_heads/git_target", false},
		{".jj/working_copy/git_target", false},
		{"git_target", false},
		// A nested .jj directory under Git refs must reset Git state.
		{".git/refs/heads/x/.jj/config", true},
	}
	for _, tc := range cases {
		if got := isProtectedVCSHookRelPath(tc.rel); got != tc.want {
			t.Errorf("isProtectedVCSHookRelPath(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}

	hidden := buildHiddenSet(defaultHiddenEntries())
	if sErr := validateSymlinkTargetForPolicy("", "bad-jj-target", ".jj/repo/store/git_target", hidden, config.VCSAllow, false); sErr != syscall.EPERM {
		t.Errorf("validateSymlinkTargetForPolicy(.jj/repo/store/git_target) = %v, want EPERM", sErr)
	}

	// Verify filteredNode enforces EPERM on nested submodule configs, non-colocated .jj Git configs, and .jj git_target.
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "repo")
	for _, d := range []string{
		dataDir,
		filepath.Join(repoDir, ".git", "modules", "vendor", "refs"),
		filepath.Join(repoDir, ".jj", "repo", "store", "git"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, wf := range []struct {
		path string
		data string
	}{
		{filepath.Join(repoDir, ".git", "modules", "vendor", "refs", "config"), "[core]\n"},
		{filepath.Join(repoDir, ".jj", "repo", "store", "git", "config.worktree"), "[core]\n"},
		{filepath.Join(repoDir, ".jj", "repo", "store", "git_target"), "../../../.git\n"},
	} {
		if err := os.WriteFile(wf.path, []byte(wf.data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.CloseAll()

	slot := hub.slots["repo"]
	repoRoot := buildRootFilteredNode(slot.root, slot)
	initTestNodeFS(repoRoot)

	lookupAttach := func(parent *filteredNode, parts ...string) (*filteredNode, fuse.EntryOut) {
		t.Helper()
		cur := parent
		var eOut fuse.EntryOut
		for _, p := range parts {
			ino, lErr := cur.Lookup(ctx, p, &eOut)
			if lErr != 0 {
				t.Fatalf("Lookup(%q): %v", p, lErr)
			}
			cur.AddChild(p, ino, true)
			cur = ino.Operations().(*filteredNode)
		}
		return cur, eOut
	}

	for _, parts := range [][]string{
		{".git", "modules", "vendor", "refs", "config"},
		{".jj", "repo", "store", "git", "config.worktree"},
		{".jj", "repo", "store", "git_target"},
	} {
		node, eOut := lookupAttach(repoRoot, parts...)
		if eOut.Mode&0o222 != 0 {
			t.Errorf("Lookup(%v) mode kept write bits: %o", parts, eOut.Mode)
		}
		if _, _, oErr := node.Open(ctx, syscall.O_RDWR); oErr != syscall.EPERM {
			t.Errorf("Open(%v, O_RDWR) = %v, want EPERM", parts, oErr)
		}
		var aOut fuse.AttrOut
		setIn := fuse.SetAttrIn{}
		setIn.Valid = fuse.FATTR_SIZE
		setIn.Size = 0
		if sErr := node.Setattr(ctx, nil, &setIn, &aOut); sErr != syscall.EPERM {
			t.Errorf("Setattr(%v) = %v, want EPERM", parts, sErr)
		}
		if xErr := node.Setxattr(ctx, "user.tag", []byte("1"), 0); xErr != syscall.EPERM {
			t.Errorf("Setxattr(%v) = %v, want EPERM", parts, xErr)
		}
		if rxErr := node.Removexattr(ctx, "user.tag"); rxErr != syscall.EPERM {
			t.Errorf("Removexattr(%v) = %v, want EPERM", parts, rxErr)
		}
	}
	storeNode, _ := lookupAttach(repoRoot, ".jj", "repo", "store")
	if uErr := storeNode.Unlink(ctx, "git_target"); uErr != syscall.EPERM {
		t.Errorf("Unlink(.jj/repo/store/git_target) = %v, want EPERM", uErr)
	}
}

func TestFilteredDirConcurrentReaddirentNoPanic(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("entry-%04d-padding-filename.txt", i)
		if err := os.WriteFile(filepath.Join(srcDir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for round := 0; round < 5; round++ {
		fh, _, odErr := root.OpendirHandle(ctx, 0)
		if odErr != 0 {
			t.Fatalf("OpendirHandle: %v", odErr)
		}
		d := fh.(*filteredDir)
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := 0; k < 40; k++ {
					// Race probe ignores directory errno under concurrent seek and read.
					_, _ = d.Readdirent(ctx)
					if k%10 == 0 {
						// Race probe ignores seek errno under concurrent directory reads.
						_ = d.Seekdir(ctx, 0)
					}
				}
			}()
		}
		wg.Wait()
		d.Releasedir(ctx, 0)
	}
}

func TestSetShareMutationSerializationAndFailedRenameLinkNoPromote(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "repo")
	singleFile := filepath.Join(base, "solo.txt")
	for _, d := range []string{
		dataDir,
		filepath.Join(repoDir, ".git", "hooks"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, wf := range []struct {
		path string
		data string
		mode os.FileMode
	}{
		{filepath.Join(repoDir, "normal.txt"), "normal\n", 0o644},
		{filepath.Join(repoDir, ".git", "HEAD"), "ref: refs/heads/main\n", 0o644},
		{filepath.Join(repoDir, "mut.txt"), "mut\n", 0o644},
		{singleFile, "solo\n", 0o600},
	} {
		if err := os.WriteFile(wf.path, []byte(wf.data), wf.mode); err != nil {
			t.Fatal(err)
		}
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
		{GuestName: "solo.txt", HostPath: singleFile, ReadOnly: false, VCSPolicy: config.VCSMask},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.CloseAll()

	slot := hub.slots["repo"]
	repoRoot := buildRootFilteredNode(slot.root, slot)
	initTestNodeFS(repoRoot)

	var eOut fuse.EntryOut
	normIno, lErr := repoRoot.Lookup(ctx, "normal.txt", &eOut)
	if lErr != 0 {
		t.Fatal(lErr)
	}
	repoRoot.AddChild("normal.txt", normIno, true)
	normNode := normIno.Operations().(*filteredNode)

	gitIno, lErr := repoRoot.Lookup(ctx, ".git", &eOut)
	if lErr != 0 {
		t.Fatal(lErr)
	}
	repoRoot.AddChild(".git", gitIno, true)
	gitNode := gitIno.Operations().(*filteredNode)

	// 1. Failed Rename (RENAME_NOREPLACE onto existing .git/HEAD) must not promote open handle.
	fh, _, oErr := normNode.Open(ctx, syscall.O_RDWR)
	if oErr != 0 {
		t.Fatalf("Open(normal.txt): %v", oErr)
	}
	sf := fh.(*safeFile)
	rErr := repoRoot.Rename(ctx, "normal.txt", gitNode, "HEAD", unix.RENAME_NOREPLACE)
	if rErr != syscall.EEXIST {
		t.Fatalf("Rename(RENAME_NOREPLACE onto existing .git/HEAD) = %v, want EEXIST", rErr)
	}
	if sf.isVCS.Load() || slot.openWritableVCSCount() != 0 {
		t.Errorf("failed Rename spuriously promoted handle: isVCS=%v openVCS=%d", sf.isVCS.Load(), slot.openWritableVCSCount())
	}
	// Downgrading to VCSMask must succeed without force and keep sf usable.
	vcsMask := config.VCSMask
	if _, err := hub.setShare("repo", nil, &vcsMask, false); err != nil {
		t.Fatalf("setShare(VCSMask) failed after unsuccessful Rename: %v", err)
	}
	if _, wErr := sf.Write(ctx, []byte("still-ok\n"), 0); wErr != 0 {
		t.Errorf("sf.Write after VCSMask downgrade = %v, want 0", wErr)
	}
	mustRelease(t, ctx, sf)

	// 2. Failed Link onto existing destination inside .git/hooks must not promote open handle.
	vcsHooks := config.VCSAllowHooks
	if _, err := hub.setShare("repo", nil, &vcsHooks, true); err != nil {
		t.Fatal(err)
	}
	gitIno2, g2Err := repoRoot.Lookup(ctx, ".git", &eOut)
	if g2Err != 0 {
		t.Fatalf("Lookup(.git): %v", g2Err)
	}
	repoRoot.AddChild(".git", gitIno2, true)
	gitNode2 := gitIno2.Operations().(*filteredNode)
	headIno, hErr := gitNode2.Lookup(ctx, "HEAD", &eOut)
	if hErr != 0 {
		t.Fatalf("Lookup(.git/HEAD): %v", hErr)
	}
	gitNode2.AddChild("HEAD", headIno, true)
	headNode := headIno.Operations().(*filteredNode)
	headFH, _, oErr := headNode.Open(ctx, syscall.O_RDWR)
	if oErr != 0 {
		t.Fatalf("Open(.git/HEAD): %v", oErr)
	}
	headSF := headFH.(*safeFile)
	if _, lkErr := gitNode2.Link(ctx, headNode, "HEAD", &eOut); lkErr != syscall.EEXIST {
		t.Errorf("Link(.git/HEAD -> existing .git/HEAD) = %v, want EEXIST", lkErr)
	}
	if headSF.isHook.Load() {
		t.Error("failed Link spuriously set isHook on .git/HEAD handle")
	}
	mustRelease(t, ctx, headSF)

	// 3. Concurrent setShare vs filteredNode and fileShareNode mutations under -race.
	mutIno, mErr := repoRoot.Lookup(ctx, "mut.txt", &eOut)
	if mErr != 0 {
		t.Fatalf("Lookup(mut.txt): %v", mErr)
	}
	repoRoot.AddChild("mut.txt", mutIno, true)
	mutNode := mutIno.Operations().(*filteredNode)
	fileSlot := hub.slots["solo.txt"]
	fNode := &fileShareNode{slot: fileSlot}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		roTrue, roFalse := true, false
		for i := 0; i < 30; i++ {
			if i%2 == 0 {
				// Race probe ignores mode toggle errors during concurrent mutations.
				_, _ = hub.setShare("repo", &roTrue, nil, true)
				// Race probe ignores mode toggle errors during concurrent mutations.
				_, _ = hub.setShare("solo.txt", &roTrue, nil, true)
			} else {
				// Race probe ignores mode toggle errors during concurrent mutations.
				_, _ = hub.setShare("repo", &roFalse, nil, true)
				// Race probe ignores mode toggle errors during concurrent mutations.
				_, _ = hub.setShare("solo.txt", &roFalse, nil, true)
			}
		}
	}()
	go func() {
		defer wg.Done()
		var aOut fuse.AttrOut
		setIn := fuse.SetAttrIn{}
		setIn.Valid = fuse.FATTR_MODE
		setIn.Mode = 0o644
		for i := 0; i < 30; i++ {
			// Race probe ignores EROFS returned while setShare toggles read-only mode.
			_ = mutNode.Setattr(ctx, nil, &setIn, &aOut)
			// Race probe ignores EROFS or EOPNOTSUPP while setShare toggles read-only mode.
			_ = mutNode.Setxattr(ctx, "user.race", []byte("1"), 0)
			// Race probe ignores EROFS or ENODATA while setShare toggles read-only mode.
			_ = mutNode.Removexattr(ctx, "user.race")
			// Race probe ignores ENOENT or EROFS on nonexistent path unlink.
			_ = repoRoot.Unlink(ctx, fmt.Sprintf("nonexistent-%d", i))
			// Race probe ignores ENOENT or EROFS on nonexistent path rmdir.
			_ = repoRoot.Rmdir(ctx, fmt.Sprintf("nonexistent-dir-%d", i))
		}
	}()
	go func() {
		defer wg.Done()
		var aOut fuse.AttrOut
		setIn := fuse.SetAttrIn{}
		setIn.Valid = fuse.FATTR_MODE
		setIn.Mode = 0o600
		for i := 0; i < 30; i++ {
			// Race probe ignores EROFS returned while setShare toggles read-only mode.
			_ = fNode.Setattr(ctx, nil, &setIn, &aOut)
			// Race probe ignores EROFS or EOPNOTSUPP while setShare toggles read-only mode.
			_ = fNode.Setxattr(ctx, "user.race", []byte("1"), 0)
			// Race probe ignores EROFS or ENODATA while setShare toggles read-only mode.
			_ = fNode.Removexattr(ctx, "user.race")
			if fh, _, oErr := fNode.Open(ctx, syscall.O_RDWR); oErr == 0 && fh != nil {
				releaseIgnoreErr(ctx, fh.(*safeFile))
			}
		}
	}()
	wg.Wait()
}

func TestCreateReadOnlyOpenAndRead(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)
	slot := newShareSlot(1, "rocreate", srcDir, false, "", root.root, root.hidden, false, config.VCSMask)
	root.slot = slot

	// Creating a new file with O_CREAT|O_RDONLY yields a readable, non-writable safeFile.
	var eOut fuse.EntryOut
	_, fh, _, cErr := root.Create(ctx, "new-ro.txt", syscall.O_CREAT|syscall.O_RDONLY, 0o644, &eOut)
	if cErr != 0 {
		t.Fatalf("Create(O_CREAT|O_RDONLY) new file = %v, want 0", cErr)
	}
	sf := fh.(*safeFile)
	if sf.writable || slot.openWritableCount() != 0 {
		t.Errorf("expected read-only Create handle: writable=%v openWritableCount=%d", sf.writable, slot.openWritableCount())
	}
	buf := make([]byte, 16)
	res, rErr := sf.Read(ctx, buf, 0)
	if rErr != 0 {
		t.Errorf("Read on O_CREAT|O_RDONLY new file = %v, want 0", rErr)
	}
	if res != nil && res.Size() != 0 {
		t.Errorf("Read size on empty new file = %d, want 0", res.Size())
	}
	mustRelease(t, ctx, sf)

	// Opening an existing file via Create(O_CREAT|O_RDONLY) reads its contents cleanly.
	if err := os.WriteFile(filepath.Join(srcDir, "exist-ro.txt"), []byte("hello-ro"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, fh2, _, cErr := root.Create(ctx, "exist-ro.txt", syscall.O_CREAT|syscall.O_RDONLY, 0o644, &eOut)
	if cErr != 0 {
		t.Fatalf("Create(O_CREAT|O_RDONLY) existing file = %v, want 0", cErr)
	}
	sf2 := fh2.(*safeFile)
	if sf2.writable || slot.openWritableCount() != 0 {
		t.Errorf("expected read-only Create handle on existing file: writable=%v openWritableCount=%d", sf2.writable, slot.openWritableCount())
	}
	res2, rErr := sf2.Read(ctx, buf, 0)
	if rErr != 0 {
		t.Fatalf("Read on O_CREAT|O_RDONLY existing file = %v, want 0", rErr)
	}
	data, st := res2.Bytes(buf)
	if st != fuse.OK {
		t.Fatalf("read result Bytes failed: %v", st)
	}
	if string(data) != "hello-ro" {
		t.Errorf("Read data = %q, want %q", string(data), "hello-ro")
	}
	mustRelease(t, ctx, sf2)
}

func TestInvalidateSlotKernelCacheLowercaseGitSubtree(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "repo", HostPath: repoDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	var eOut fuse.EntryOut
	repoIno, lErr := hub.Lookup(ctx, "repo", &eOut)
	if lErr != 0 {
		t.Fatalf("hub.Lookup(repo): %v", lErr)
	}
	repoRoot := repoIno.Operations().(*filteredNode)

	gitIno, lErr := repoRoot.Lookup(ctx, ".git", &eOut)
	if lErr != 0 {
		t.Fatalf("Lookup(.git): %v", lErr)
	}
	repoRoot.AddChild(".git", gitIno, true)
	gitNode := gitIno.Operations().(*filteredNode)

	headIno, lErr := gitNode.Lookup(ctx, "HEAD", &eOut)
	if lErr != 0 {
		t.Fatalf("Lookup(.git/HEAD): %v", lErr)
	}
	gitNode.AddChild("HEAD", headIno, true)

	vcsMask := config.VCSMask
	if _, err := hub.setShare("repo", nil, &vcsMask, true); err != nil {
		t.Fatalf("setShare(VCSMask): %v", err)
	}

	if repoIno.GetChild(".git") != nil {
		t.Error("expected lowercase .git child to be removed from repoIno")
	}
	if gitIno.GetChild("HEAD") != nil {
		t.Error("expected .git descendant HEAD to be removed by invalidateInodeSubtree")
	}
}

func TestSetattrAndStatxOnUnlinkedAndTmpfileHandles(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)
	idMap := newGuestIDMap(true, config.GuestUID, config.GuestGID)
	slot := newShareSlotWithIDMap(1, "unlinked", srcDir, false, "", root.root, root.hidden, false, config.VCSMask, idMap)
	root.slot = slot
	root.idMap = idMap

	filePath := filepath.Join(srcDir, "ephemeral.txt")
	if err := os.WriteFile(filePath, []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}

	var eOut fuse.EntryOut
	fIno, lErr := root.Lookup(ctx, "ephemeral.txt", &eOut)
	if lErr != 0 {
		t.Fatalf("Lookup(ephemeral.txt): %v", lErr)
	}
	root.AddChild("ephemeral.txt", fIno, true)
	fNode := fIno.Operations().(*filteredNode)

	fh, _, oErr := fNode.Open(ctx, syscall.O_RDWR)
	if oErr != 0 {
		t.Fatalf("Open(ephemeral.txt): %v", oErr)
	}
	sf := fh.(*safeFile)
	defer releaseIgnoreErr(ctx, sf)

	// Unlink the file and detach its inode so path-based lookup would return ENOENT.
	if uErr := root.Unlink(ctx, "ephemeral.txt"); uErr != 0 {
		t.Fatalf("Unlink(ephemeral.txt): %v", uErr)
	}
	root.RmChild("ephemeral.txt")

	var aOut fuse.AttrOut
	truncIn := fuse.SetAttrIn{}
	truncIn.Valid = fuse.FATTR_SIZE
	truncIn.Size = 4
	if sErr := fNode.Setattr(ctx, sf, &truncIn, &aOut); sErr != 0 || aOut.Size != 4 {
		t.Errorf("Setattr on unlinked open handle = (%v, size=%d), want (0, 4)", sErr, aOut.Size)
	}
	if aOut.Uid != config.GuestUID || aOut.Gid != config.GuestGID {
		t.Errorf("Setattr on unlinked handle UID:GID = %d:%d, want %d:%d", aOut.Uid, aOut.Gid, config.GuestUID, config.GuestGID)
	}

	var sxOut fuse.StatxOut
	if sxErr := fNode.Statx(ctx, sf, 0, unix.STATX_BASIC_STATS, &sxOut); sxErr != 0 {
		t.Errorf("Statx on unlinked open handle = %v, want 0", sxErr)
	}
	if sxOut.Size != 4 || sxOut.Uid != config.GuestUID || sxOut.Gid != config.GuestGID {
		t.Errorf("Statx on unlinked handle = (size=%d uid=%d gid=%d), want (4, %d, %d)",
			sxOut.Size, sxOut.Uid, sxOut.Gid, config.GuestUID, config.GuestGID)
	}

	// Verify Setattr and Statx on O_TMPFILE handle when supported by underlying FS.
	tmpIno, tmpFH, _, tErr := root.Tmpfile(ctx, syscall.O_RDWR, 0o600, &eOut)
	if tErr == syscall.EOPNOTSUPP || tErr == syscall.EISDIR {
		t.Skipf("O_TMPFILE unsupported on test filesystem: %v", tErr)
	}
	if tErr != 0 {
		t.Fatalf("Tmpfile: %v", tErr)
	}
	tmpSF := tmpFH.(*safeFile)
	defer releaseIgnoreErr(ctx, tmpSF)
	tmpNode := tmpIno.Operations().(*filteredNode)

	if _, wErr := tmpSF.Write(ctx, []byte("abcdef"), 0); wErr != 0 {
		t.Fatalf("tmpSF.Write: %v", wErr)
	}
	truncIn.Size = 3
	if sErr := tmpNode.Setattr(ctx, tmpSF, &truncIn, &aOut); sErr != 0 || aOut.Size != 3 {
		t.Errorf("Setattr on O_TMPFILE handle = (%v, size=%d), want (0, 3)", sErr, aOut.Size)
	}
	if sxErr := tmpNode.Statx(ctx, tmpSF, 0, unix.STATX_BASIC_STATS, &sxOut); sxErr != 0 || sxOut.Size != 3 {
		t.Errorf("Statx on O_TMPFILE handle = (%v, size=%d), want (0, 3)", sxErr, sxOut.Size)
	}
}

func TestFileShareNodeHardlinkHandleSetattrAndXattrRejection(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	singleFile := filepath.Join(base, "solo.txt")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singleFile, []byte("payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "solo.txt", HostPath: singleFile, ReadOnly: false, VCSPolicy: config.VCSMask},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.CloseAll()

	fNode := &fileShareNode{slot: hub.slots["solo.txt"]}
	fh, _, oErr := fNode.Open(ctx, syscall.O_RDWR)
	if oErr != 0 {
		t.Fatalf("fileShareNode.Open(O_RDWR): %v", oErr)
	}
	sf := fh.(*safeFile)
	defer releaseIgnoreErr(ctx, sf)

	// Add a second hard link on the host after open.
	hardPeer := filepath.Join(base, "solo-peer.txt")
	if err := os.Link(singleFile, hardPeer); err != nil {
		t.Fatal(err)
	}

	var aOut fuse.AttrOut
	setIn := fuse.SetAttrIn{}
	setIn.Valid = fuse.FATTR_SIZE
	setIn.Size = 2
	if sErr := fNode.Setattr(ctx, sf, &setIn, &aOut); sErr != syscall.EPERM {
		t.Errorf("fileShareNode.Setattr via open handle with Nlink=2 = %v, want EPERM", sErr)
	}
	if xErr := fNode.Setxattr(ctx, "user.tag", []byte("v"), 0); xErr != syscall.EPERM {
		t.Errorf("fileShareNode.Setxattr with Nlink=2 = %v, want EPERM", xErr)
	}
	if xErr := fNode.Removexattr(ctx, "user.tag"); xErr != syscall.EPERM {
		t.Errorf("fileShareNode.Removexattr with Nlink=2 = %v, want EPERM", xErr)
	}

	// Deleting the extra link restores handle Setattr.
	if err := os.Remove(hardPeer); err != nil {
		t.Fatal(err)
	}
	if sErr := fNode.Setattr(ctx, sf, &setIn, &aOut); sErr != 0 || aOut.Size != 2 {
		t.Errorf("fileShareNode.Setattr via open handle with Nlink=1 = (%v, size=%d), want (0, 2)", sErr, aOut.Size)
	}
}

func TestHubLookupRemoveRace(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	repoDir := filepath.Join(base, "repo")
	for _, d := range []string{dataDir, repoDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	hub, err := NewWorkspaceHubWithOptions(nil, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	for round := 0; round < 20; round++ {
		if _, err := hub.addShare(HubShareConfig{
			GuestName: "repo",
			HostPath:  repoDir,
			ReadOnly:  true,
			VCSPolicy: config.VCSMask,
		}); err != nil {
			t.Fatalf("addShare round %d: %v", round, err)
		}
		var eOut fuse.EntryOut
		if _, lErr := hub.Lookup(ctx, "repo", &eOut); lErr != 0 {
			t.Fatalf("initial Lookup round %d: %v", round, lErr)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				var out fuse.EntryOut
				// Race probe ignores ENOENT returned during concurrent share removal.
				_, _ = hub.Lookup(ctx, "repo", &out)
			}
		}()
		go func() {
			defer wg.Done()
			// Race probe removes the share concurrently while lookups run.
			if err := hub.removeShare("repo", true); err != nil {
				t.Errorf("removeShare round %d: %v", round, err)
			}
		}()
		wg.Wait()

		if _, lErr := hub.Lookup(ctx, "repo", &eOut); lErr != syscall.ENOENT {
			t.Errorf("Lookup after removeShare round %d = %v, want ENOENT", round, lErr)
		}
	}
}

func TestLaunchFilterDaemonExitZeroLargePayloadAndFIFOLogs(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mntDir := filepath.Join(base, "mnt")
	if err := os.MkdirAll(mntDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Child that exits 0 before mounting formats cleanly without %!w(<nil>).
	pidZero := filepath.Join(base, "zero.pid")
	_, err = launchFilterDaemon(daemonLaunchConfig{
		exePath:        "/bin/sh",
		args:           []string{"-c", "exit 0"},
		mntDir:         mntDir,
		pidFile:        pidZero,
		label:          "FUSE test",
		startupTimeout: 500 * time.Millisecond,
		readyCheck:     func() bool { return false },
	})
	if err == nil {
		t.Fatal("expected error when child exits 0 before mounting")
	}
	if !strings.Contains(err.Error(), "exit status 0") {
		t.Errorf("expected 'exit status 0' in error, got %q", err.Error())
	}
	if strings.Contains(err.Error(), "%!w") {
		t.Errorf("error contains raw format verb: %q", err.Error())
	}

	// 2. Large bootstrap pipe payload (>64 KiB) with stalling child times out cleanly without hanging.
	pidLarge := filepath.Join(base, "large.pid")
	largePayload := bytes.Repeat([]byte("A"), 256*1024)
	start := time.Now()
	_, err = launchFilterDaemon(daemonLaunchConfig{
		exePath:        "/bin/sh",
		args:           []string{"-c", "sleep 10"},
		mntDir:         mntDir,
		pidFile:        pidLarge,
		pipePayload:    largePayload,
		label:          "FUSE large",
		startupTimeout: 150 * time.Millisecond,
		readyCheck:     func() bool { return false },
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error when stalling child fails to drain large bootstrap pipe")
	}
	if elapsed > 3*time.Second {
		t.Errorf("launchFilterDaemon blocked too long on large pipe write: %v", elapsed)
	}

	// 3. FIFO at pidFile or stderr log path is rejected without blocking.
	fifoPID := filepath.Join(base, "blocked.pid")
	if err := syscall.Mkfifo(fifoPID, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	fifoDone := make(chan error, 2)
	go func() {
		fifoDone <- writePIDFileNoFollow(fifoPID, 12345)
	}()
	select {
	case wErr := <-fifoDone:
		if wErr == nil || !strings.Contains(wErr.Error(), "non-regular") {
			t.Errorf("writePIDFileNoFollow(FIFO) = %v, want non-regular error", wErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("writePIDFileNoFollow blocked on FIFO")
	}

	fifoErr := filepath.Join(base, "blocked.err")
	if err := syscall.Mkfifo(fifoErr, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	go func() {
		f, oErr := openDaemonStderrFile(fifoErr)
		closeIgnoreErr(f)
		fifoDone <- oErr
	}()
	select {
	case oErr := <-fifoDone:
		if oErr == nil || !strings.Contains(oErr.Error(), "non-regular") {
			t.Errorf("openDaemonStderrFile(FIFO) = %v, want non-regular error", oErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("openDaemonStderrFile blocked on FIFO")
	}
}

func TestSetlkwRevokeAndSetShareRemoveShareNoDeadlock(t *testing.T) {
	// Verify singular and plural error wording for open writable file handles.
	if err := openWritableHandlesError("app", 1); err.Error() != `share "app" has 1 open writable file handle. Close it in the sandbox or pass --force` {
		t.Errorf("singular error = %q", err.Error())
	}
	if err := openWritableHandlesError("app", 2); err.Error() != `share "app" has 2 open writable file handles. Close them in the sandbox or pass --force` {
		t.Errorf("plural error = %q", err.Error())
	}

	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	lockTarget := filepath.Join(projDir, "locked.txt")
	if err := os.WriteFile(lockTarget, []byte("lock-data\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "proj", HostPath: projDir, ReadOnly: false, VCSPolicy: config.VCSMask},
	}, HubOptions{HomeReal: base, DataDir: dataDir, MSBHome: filepath.Join(base, "msb")})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()

	slot := hub.slots["proj"]
	root := buildRootFilteredNode(slot.root, slot)
	initTestNodeFS(root)

	var eOut fuse.EntryOut
	fileIno, errNo := root.Lookup(ctx, "locked.txt", &eOut)
	if errNo != 0 {
		t.Fatalf("Lookup(locked.txt): %v", errNo)
	}
	root.AddChild("locked.txt", fileIno, true)
	fileNode := fileIno.Operations().(*filteredNode)

	// Hold an exclusive flock on a separate host descriptor so Setlkw contends.
	holder, err := os.OpenFile(lockTarget, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIgnoreErr(holder)
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("Flock(LOCK_EX): %v", err)
	}

	// Open one writable handle and verify singular wording when setShare omits --force.
	fh1, _, errNo := fileNode.Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatalf("Open(O_RDWR) #1: %v", errNo)
	}
	sf1 := fh1.(*safeFile)
	roTrue := true
	if _, err := hub.setShare("proj", &roTrue, nil, false); err == nil || !strings.Contains(err.Error(), "1 open writable file handle. Close it in the sandbox") {
		t.Errorf("setShare without force = %v, want singular Close it error", err)
	}

	// Block sf1.Setlkw on the contended flock, then downgrade with setShare(force=true).
	lk := fuse.FileLock{Typ: syscall.F_WRLCK}
	setlkwDone := make(chan syscall.Errno, 1)
	go func() {
		setlkwDone <- sf1.Setlkw(ctx, 1, &lk, fuse.FUSE_LK_FLOCK)
	}()
	time.Sleep(15 * time.Millisecond)

	setDone := make(chan error, 1)
	go func() {
		_, sErr := hub.setShare("proj", &roTrue, nil, true)
		setDone <- sErr
	}()
	select {
	case sErr := <-setDone:
		if sErr != nil {
			t.Fatalf("setShare(ro, force=true) failed: %v", sErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("setShare deadlocked while Setlkw waited on contended lock")
	}
	select {
	case lErr := <-setlkwDone:
		if lErr != syscall.EROFS {
			t.Errorf("sf1.Setlkw after setShare(ro, force) = %v, want EROFS", lErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sf1.Setlkw did not wake up after revoke")
	}
	releaseIgnoreErr(ctx, sf1)

	// Switch share back to rw, contend Setlkw again, then detach via removeShare(force=true).
	roFalse := false
	if _, err := hub.setShare("proj", &roFalse, nil, false); err != nil {
		t.Fatalf("setShare(rw): %v", err)
	}
	fh2, _, errNo := fileNode.Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatalf("Open(O_RDWR) #2: %v", errNo)
	}
	sf2 := fh2.(*safeFile)
	setlkwDone2 := make(chan syscall.Errno, 1)
	go func() {
		setlkwDone2 <- sf2.Setlkw(ctx, 2, &lk, fuse.FUSE_LK_FLOCK)
	}()
	time.Sleep(15 * time.Millisecond)

	rmDone := make(chan error, 1)
	go func() {
		rmDone <- hub.removeShare("proj", true)
	}()
	select {
	case rErr := <-rmDone:
		if rErr != nil {
			t.Fatalf("removeShare(force=true) failed: %v", rErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("removeShare deadlocked while Setlkw waited on contended lock")
	}
	select {
	case lErr := <-setlkwDone2:
		if lErr != syscall.ESTALE {
			t.Errorf("sf2.Setlkw after removeShare(force) = %v, want ESTALE", lErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sf2.Setlkw did not wake up after detach")
	}
	releaseIgnoreErr(ctx, sf2)

	// Verify Setlkw wakes on context cancel and acquires once the holder unlocks.
	if _, err := hub.addShare(HubShareConfig{GuestName: "proj", HostPath: projDir, ReadOnly: false, VCSPolicy: config.VCSMask}); err != nil {
		t.Fatalf("re-add proj: %v", err)
	}
	slot2 := hub.slots["proj"]
	root2 := buildRootFilteredNode(slot2.root, slot2)
	initTestNodeFS(root2)
	fileIno2, errNo := root2.Lookup(ctx, "locked.txt", &eOut)
	if errNo != 0 {
		t.Fatalf("Lookup(locked.txt) #2: %v", errNo)
	}
	root2.AddChild("locked.txt", fileIno2, true)
	fh3, _, errNo := fileIno2.Operations().(*filteredNode).Open(ctx, syscall.O_RDWR)
	if errNo != 0 {
		t.Fatalf("Open(O_RDWR) #3: %v", errNo)
	}
	sf3 := fh3.(*safeFile)
	defer releaseIgnoreErr(ctx, sf3)

	cancelCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	if cErr := sf3.Setlkw(cancelCtx, 3, &lk, fuse.FUSE_LK_FLOCK); cErr != syscall.EINTR {
		t.Errorf("sf3.Setlkw on canceled context = %v, want EINTR", cErr)
	}

	acquireDone := make(chan syscall.Errno, 1)
	go func() {
		acquireDone <- sf3.Setlkw(ctx, 3, &lk, fuse.FUSE_LK_FLOCK)
	}()
	time.Sleep(15 * time.Millisecond)
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatalf("Flock(LOCK_UN): %v", err)
	}
	select {
	case aErr := <-acquireDone:
		if aErr != 0 {
			t.Errorf("sf3.Setlkw after unlock = %v, want 0", aErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sf3.Setlkw did not acquire lock after holder unlocked")
	}
}

func TestVCSAllowPointerFilesProtectionAndDowngrade(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	wtDir := filepath.Join(base, "worktree")
	mainRepoDir := filepath.Join(base, "mainrepo")
	for _, d := range []string{
		dataDir,
		wtDir,
		filepath.Join(mainRepoDir, ".git"),
		filepath.Join(mainRepoDir, "sub"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	const wtGitContent = "gitdir: ../mainrepo/.git/worktrees/wt1\n"
	const subGitContent = "gitdir: ../.git/modules/sub\n"
	const fossilContent = "fossil-db-marker\n"
	for _, wf := range []struct {
		path string
		data string
	}{
		{filepath.Join(wtDir, ".git"), wtGitContent},
		{filepath.Join(wtDir, "src.txt"), "copy-payload\n"},
		{filepath.Join(mainRepoDir, "sub", ".git"), subGitContent},
		{filepath.Join(mainRepoDir, "_fossil_"), fossilContent},
		{filepath.Join(mainRepoDir, "src.txt"), "copy-payload\n"},
	} {
		if err := os.WriteFile(wf.path, []byte(wf.data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "wt", HostPath: wtDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
		{GuestName: "mainrepo", HostPath: mainRepoDir, ReadOnly: false, VCSPolicy: config.VCSAllow},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatalf("NewWorkspaceHubWithOptions: %v", err)
	}
	defer hub.CloseAll()

	sockPath := filepath.Join(base, "ws.sock")
	ln, err := listenVerifiedUnixSocket(sockPath, hub)
	if err != nil {
		t.Fatalf("listenVerifiedUnixSocket: %v", err)
	}
	defer closeIgnoreErr(ln)

	wtSlot := hub.slots["wt"]
	wtRoot := buildRootFilteredNode(wtSlot.root, wtSlot)
	initTestNodeFS(wtRoot)

	mainSlot := hub.slots["mainrepo"]
	mainRoot := buildRootFilteredNode(mainSlot.root, mainSlot)
	initTestNodeFS(mainRoot)

	lookupAttach := func(parent *filteredNode, parts ...string) (*fs.Inode, *filteredNode, fuse.EntryOut) {
		t.Helper()
		cur := parent
		var lastIno *fs.Inode
		var eOut fuse.EntryOut
		for _, p := range parts {
			ino, lErr := cur.Lookup(ctx, p, &eOut)
			if lErr != 0 {
				t.Fatalf("Lookup(%q): %v", p, lErr)
			}
			cur.AddChild(p, ino, true)
			lastIno = ino
			cur = ino.Operations().(*filteredNode)
		}
		return lastIno, cur, eOut
	}

	// Verify real .git directory stays writable under VCSAllow (needed for .git/index.lock and O_TMPFILE).
	_, gitDirNode, gitDirOut := lookupAttach(mainRoot, ".git")
	if gitDirOut.Mode&0o200 == 0 {
		t.Errorf(".git directory lost owner write bit under VCSAllow: %o", gitDirOut.Mode)
	}
	var eTmp fuse.EntryOut
	if _, tmpFH, _, tmpErr := gitDirNode.Tmpfile(ctx, syscall.O_RDWR, 0o600, &eTmp); tmpErr == 0 {
		mustRelease(t, ctx, tmpFH.(fs.FileReleaser))
	} else if tmpErr != syscall.EOPNOTSUPP && tmpErr != syscall.EISDIR {
		t.Errorf("Tmpfile inside .git directory under VCSAllow = %v, want 0", tmpErr)
	}

	// Verify worktree .git file, submodule sub/.git file, and _fossil_ file are write-protected under VCSAllow.
	pointerCases := []struct {
		name     string
		root     *filteredNode
		parts    []string
		hostFile string
		wantData string
	}{
		{"worktree .git", wtRoot, []string{".git"}, filepath.Join(wtDir, ".git"), wtGitContent},
		{"submodule sub/.git", mainRoot, []string{"sub", ".git"}, filepath.Join(mainRepoDir, "sub", ".git"), subGitContent},
		{"_fossil_ file", mainRoot, []string{"_fossil_"}, filepath.Join(mainRepoDir, "_fossil_"), fossilContent},
	}

	for _, tc := range pointerCases {
		_, srcNode, _ := lookupAttach(tc.root, "src.txt")
		srcFH, _, srcOpenErr := srcNode.Open(ctx, syscall.O_RDONLY)
		if srcOpenErr != 0 {
			t.Fatalf("%s: Open(src.txt): %v", tc.name, srcOpenErr)
		}
		defer releaseIgnoreErr(ctx, srcFH.(fs.FileReleaser))

		ptrIno, ptrNode, ptrOut := lookupAttach(tc.root, tc.parts...)
		if ptrOut.Mode&0o222 != 0 {
			t.Errorf("%s: Lookup mode kept write bits: %o", tc.name, ptrOut.Mode)
		}
		var gOut fuse.AttrOut
		if gErr := ptrNode.Getattr(ctx, nil, &gOut); gErr != 0 || gOut.Mode&0o222 != 0 {
			t.Errorf("%s: Getattr = (%v, mode=%o), want write bits masked", tc.name, gErr, gOut.Mode)
		}
		var sxOut fuse.StatxOut
		if sxErr := ptrNode.Statx(ctx, nil, 0, unix.STATX_BASIC_STATS, &sxOut); sxErr != 0 || sxOut.Mode&0o222 != 0 {
			t.Errorf("%s: Statx = (%v, mode=%o), want write bits masked", tc.name, sxErr, sxOut.Mode)
		}
		for _, wrFlags := range []uint32{syscall.O_WRONLY, syscall.O_RDWR, syscall.O_WRONLY | syscall.O_TRUNC} {
			if _, _, oErr := ptrNode.Open(ctx, wrFlags); oErr != syscall.EPERM {
				t.Errorf("%s: Open(flags=%#x) = %v, want EPERM", tc.name, wrFlags, oErr)
			}
		}

		// Read-only open succeeds and masks write bits, while Setattr and CopyFileRange fail with EPERM.
		roFH, _, roErr := ptrNode.Open(ctx, syscall.O_RDONLY)
		if roErr != 0 {
			t.Fatalf("%s: Open(O_RDONLY) = %v, want 0", tc.name, roErr)
		}
		roSF := roFH.(*safeFile)
		if gErr := roSF.Getattr(ctx, &gOut); gErr != 0 || gOut.Mode&0o222 != 0 {
			t.Errorf("%s: safeFile.Getattr = (%v, mode=%o), want write bits masked", tc.name, gErr, gOut.Mode)
		}
		if sxErr := roSF.Statx(ctx, 0, unix.STATX_BASIC_STATS, &sxOut); sxErr != 0 || sxOut.Mode&0o222 != 0 {
			t.Errorf("%s: safeFile.Statx = (%v, mode=%o), want write bits masked", tc.name, sxErr, sxOut.Mode)
		}
		setIn := fuse.SetAttrIn{}
		setIn.Valid = fuse.FATTR_SIZE
		setIn.Size = 0
		if sErr := ptrNode.Setattr(ctx, nil, &setIn, &gOut); sErr != syscall.EPERM {
			t.Errorf("%s: Setattr(nil handle) = %v, want EPERM", tc.name, sErr)
		}
		if sErr := ptrNode.Setattr(ctx, roSF, &setIn, &gOut); sErr != syscall.EPERM {
			t.Errorf("%s: Setattr(ro handle) = %v, want EPERM", tc.name, sErr)
		}
		if xErr := ptrNode.Setxattr(ctx, "user.tag", []byte("x"), 0); xErr != syscall.EPERM {
			t.Errorf("%s: Setxattr = %v, want EPERM", tc.name, xErr)
		}
		if rxErr := ptrNode.Removexattr(ctx, "user.tag"); rxErr != syscall.EPERM {
			t.Errorf("%s: Removexattr = %v, want EPERM", tc.name, rxErr)
		}
		if _, cErr := tc.root.CopyFileRange(ctx, srcFH, 0, ptrIno, roSF, 0, 4, 0); cErr != syscall.EPERM {
			t.Errorf("%s: CopyFileRange = %v, want EPERM", tc.name, cErr)
		}
		var lkOut fuse.EntryOut
		if _, lkErr := tc.root.Link(ctx, ptrNode, "hardlink-bypass", &lkOut); lkErr != syscall.EPERM {
			t.Errorf("%s: Link to plain name = %v, want EPERM", tc.name, lkErr)
		}
		mustRelease(t, ctx, roSF)

		got, rErr := os.ReadFile(tc.hostFile)
		if rErr != nil || string(got) != tc.wantData {
			t.Errorf("%s: host content mutated to (%q, %v), want %q", tc.name, string(got), rErr, tc.wantData)
		}
	}

	// Verify VCSAllowHooks -> VCSAllow downgrade blocks without force and revokes open writable FDs on sub/.git and _fossil_.
	vcsHooks := config.VCSAllowHooks
	vcsAllow := config.VCSAllow
	if _, err := SetHubShare(sockPath, "mainrepo", nil, &vcsHooks, true); err != nil {
		t.Fatalf("SetHubShare(VCSAllowHooks): %v", err)
	}
	_, subGitNode, _ := lookupAttach(mainRoot, "sub", ".git")
	_, fossilNode, _ := lookupAttach(mainRoot, "_fossil_")

	subFH, _, sErr := subGitNode.Open(ctx, syscall.O_RDWR)
	if sErr != 0 {
		t.Fatalf("Open(sub/.git, O_RDWR) under VCSAllowHooks: %v", sErr)
	}
	subSF := subFH.(*safeFile)
	defer releaseIgnoreErr(ctx, subSF)

	fossilFH, _, fErr := fossilNode.Open(ctx, syscall.O_RDWR)
	if fErr != 0 {
		t.Fatalf("Open(_fossil_, O_RDWR) under VCSAllowHooks: %v", fErr)
	}
	fossilSF := fossilFH.(*safeFile)
	defer releaseIgnoreErr(ctx, fossilSF)

	if !subSF.isHook.Load() || !fossilSF.isHook.Load() {
		t.Fatalf("expected isHook=true on pointer file handles (sub=%v fossil=%v)", subSF.isHook.Load(), fossilSF.isHook.Load())
	}
	if _, err := SetHubShare(sockPath, "mainrepo", nil, &vcsAllow, false); err == nil || !strings.Contains(err.Error(), "2 open writable file handles") {
		t.Fatalf("SetHubShare(VCSAllow, force=false) = %v, want 2 open writable file handles error", err)
	}
	if _, err := SetHubShare(sockPath, "mainrepo", nil, &vcsAllow, true); err != nil {
		t.Fatalf("SetHubShare(VCSAllow, force=true): %v", err)
	}
	if _, wErr := subSF.Write(ctx, []byte("evil"), 0); wErr != syscall.EROFS {
		t.Errorf("sub/.git Write after downgrade = %v, want EROFS", wErr)
	}
	if _, wErr := fossilSF.Write(ctx, []byte("evil"), 0); wErr != syscall.EROFS {
		t.Errorf("_fossil_ Write after downgrade = %v, want EROFS", wErr)
	}
}

func TestFilteredNodeBoundaryErrorsAndWalkLimits(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)
	if err := os.MkdirAll(filepath.Join(srcDir, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "existing.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	// openRegularViaOPath edge errors: nil root (EIO), directory (EISDIR), O_DIRECTORY on file (ENOTDIR).
	if _, _, e := openRegularViaOPath(nil, "existing.txt", syscall.O_RDONLY, true, false); e != syscall.EIO {
		t.Errorf("openRegularViaOPath(nil root) = %v, want EIO", e)
	}
	if _, _, e := openRegularViaOPath(root.root, "adir", syscall.O_RDONLY, true, false); e != syscall.EISDIR {
		t.Errorf("openRegularViaOPath(dir) = %v, want EISDIR", e)
	}
	if _, _, e := openRegularViaOPath(root.root, "existing.txt", syscall.O_RDONLY|syscall.O_DIRECTORY, true, false); e != syscall.ENOTDIR {
		t.Errorf("openRegularViaOPath(O_DIRECTORY on file) = %v, want ENOTDIR", e)
	}

	// filteredNode.Create error paths: O_EXCL on existing file -> EEXIST, Create onto directory -> EISDIR.
	var eOut fuse.EntryOut
	if _, _, _, e := root.Create(ctx, "existing.txt", syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR, 0o644, &eOut); e != syscall.EEXIST {
		t.Errorf("Create(existing.txt, O_EXCL) = %v, want EEXIST", e)
	}
	if _, _, _, e := root.Create(ctx, "adir", syscall.O_CREAT|syscall.O_RDWR, 0o644, &eOut); e != syscall.EISDIR {
		t.Errorf("Create(adir) = %v, want EISDIR", e)
	}

	// filteredNode.Link targeting a directory returns EPERM.
	dirIno, lErr := root.Lookup(ctx, "adir", &eOut)
	if lErr != 0 {
		t.Fatalf("Lookup(adir): %v", lErr)
	}
	root.AddChild("adir", dirIno, true)
	if _, e := root.Link(ctx, dirIno.Operations().(*filteredNode), "dir-hardlink", &eOut); e != syscall.EPERM {
		t.Errorf("Link(directory) = %v, want EPERM", e)
	}

	// walkMovedDir returns EPERM when depth exceeds maxRenameWalkDepth or entries exceed maxRenameWalkEntries.
	dirFD, err := unix.Open(srcDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFD(dirFD)

	var targets []movedHandleTarget
	visited := 0
	if e := walkMovedDir(dirFD, "a", "b", maxRenameWalkDepth+1, &visited, root.hidden, config.VCSMask, false, &targets); e != syscall.EPERM {
		t.Errorf("walkMovedDir(depth > max) = %v, want EPERM", e)
	}
	visited = maxRenameWalkEntries
	if e := walkMovedDir(dirFD, "a", "b", 1, &visited, root.hidden, config.VCSMask, false, &targets); e != syscall.EPERM {
		t.Errorf("walkMovedDir(visited > max) = %v, want EPERM", e)
	}
}

func TestHubSocketClientErrorsStaleUnlinkAndSubtreeRemoval(t *testing.T) {
	ctx := context.Background()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(base, "data")
	projDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(projDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "sub", "item.txt"), []byte("data\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. removeShare invalidates nested child inodes and detaches the share cleanly.
	hub, err := NewWorkspaceHubWithOptions([]HubShareConfig{
		{GuestName: "proj", HostPath: projDir, ReadOnly: false, VCSPolicy: config.VCSMask},
	}, HubOptions{HomeReal: base, DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.CloseAll()
	initTestNodeFS(hub)

	var eOut fuse.EntryOut
	projIno, lErr := hub.Lookup(ctx, "proj", &eOut)
	if lErr != 0 {
		t.Fatalf("hub.Lookup(proj): %v", lErr)
	}
	projNode := projIno.Operations().(*filteredNode)
	subIno, lErr := projNode.Lookup(ctx, "sub", &eOut)
	if lErr != 0 {
		t.Fatalf("projNode.Lookup(sub): %v", lErr)
	}
	projNode.AddChild("sub", subIno, true)
	subNode := subIno.Operations().(*filteredNode)
	itemIno, lErr := subNode.Lookup(ctx, "item.txt", &eOut)
	if lErr != 0 {
		t.Fatalf("subNode.Lookup(item.txt): %v", lErr)
	}
	subNode.AddChild("item.txt", itemIno, true)
	itemFH, _, oErr := itemIno.Operations().(*filteredNode).Open(ctx, syscall.O_RDWR)
	if oErr != 0 {
		t.Fatalf("Open(item.txt): %v", oErr)
	}
	itemSF := itemFH.(*safeFile)
	defer releaseIgnoreErr(ctx, itemSF)

	if err := hub.removeShare("proj", true); err != nil {
		t.Fatalf("hub.removeShare(proj): %v", err)
	}
	if len(projIno.Children()) != 0 {
		t.Errorf("expected projIno children cleared after removeShare, got %d", len(projIno.Children()))
	}
	if hub.GetChild("proj") != nil {
		t.Error("expected hub child proj detached after removeShare")
	}
	if _, wErr := itemSF.Write(ctx, []byte("x"), 0); wErr != syscall.ESTALE {
		t.Errorf("itemSF.Write after removeShare = %v, want ESTALE", wErr)
	}

	// 2. StartHubSubprocessWithOptions rejects an initial share list exceeding maxHubControlBytes.
	var hugeInitial []HubShareConfig
	for i := 0; i < 600; i++ {
		hugeInitial = append(hugeInitial, HubShareConfig{
			GuestName: fmt.Sprintf("share-%04d", i),
			HostPath:  filepath.Join(base, strings.Repeat("segment/", 15), fmt.Sprintf("dir-%04d", i)),
			ReadOnly:  true,
			VCSPolicy: config.VCSMask,
		})
	}
	if _, err := StartHubSubprocessWithOptions(
		"/bin/false",
		filepath.Join(base, "huge-mnt"),
		filepath.Join(base, "huge-sock", "ws.sock"),
		filepath.Join(base, "huge-sock", "ws.pid"),
		hugeInitial,
		HubOptions{HomeReal: base, DataDir: dataDir},
		true,
	); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("StartHubSubprocessWithOptions(oversized) = %v, want exceeds limit error", err)
	}

	// 3. launchFilterDaemon happy path writes 0600 pidfile when readyCheck returns true.
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skipf("sleep binary unavailable: %v", err)
	}
	happyPIDFile := filepath.Join(base, "happy-daemon", "daemon.pid")
	happyMnt := filepath.Join(base, "happy-daemon", "mnt")
	if err := os.MkdirAll(happyMnt, 0o700); err != nil {
		t.Fatal(err)
	}
	pid, err := launchFilterDaemon(daemonLaunchConfig{
		exePath:        sleepPath,
		args:           []string{"5"},
		mntDir:         happyMnt,
		pidFile:        happyPIDFile,
		dieWithParent:  true,
		label:          "test-happy-daemon",
		startupTimeout: time.Second,
		readyCheck:     func() bool { return true },
	})
	if err != nil || pid <= 0 {
		t.Fatalf("launchFilterDaemon happy path = (%d, %v), want positive PID", pid, err)
	}
	t.Cleanup(func() {
		// Child process may already exit before cleanup runs.
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})
	pidRaw, err := os.ReadFile(happyPIDFile)
	if err != nil {
		t.Fatalf("read pidfile: %v", err)
	}
	if strings.TrimSpace(string(pidRaw)) != strconv.Itoa(pid) {
		t.Errorf("pidfile content = %q, want %d", strings.TrimSpace(string(pidRaw)), pid)
	}
	if pidInfo, err := os.Lstat(happyPIDFile); err != nil || pidInfo.Mode().Perm() != 0o600 {
		t.Errorf("pidfile mode = (%v, %v), want 0600", pidInfo, err)
	}

	// 4. listenVerifiedUnixSocket unlinks a stale Unix socket file left by a dead process.
	staleSock := filepath.Join(base, "stale", "ws.sock")
	if err := os.MkdirAll(filepath.Dir(staleSock), 0o700); err != nil {
		t.Fatal(err)
	}
	rawStale, err := net.ListenUnix("unix", &net.UnixAddr{Name: staleSock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	rawStale.SetUnlinkOnClose(false)
	if err := rawStale.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(staleSock); err != nil {
		t.Fatalf("expected stale socket file to remain before bind: %v", err)
	}
	reboundLn, err := listenVerifiedUnixSocket(staleSock, hub)
	if err != nil {
		t.Fatalf("listenVerifiedUnixSocket(stale socket): %v", err)
	}
	defer closeIgnoreErr(reboundLn)
	if shares, err := ListHubSharesWithTimeout(staleSock, 2*time.Second); err != nil || len(shares) != 0 {
		t.Errorf("ListHubSharesWithTimeout(rebound) = (%+v, %v), want empty slice and nil error", shares, err)
	}

	// 5. callHubSocketWithUIDAndTimeout error paths: symlink, non-socket, oversized/invalid/empty-error responses.
	symSock := filepath.Join(base, "sym.sock")
	if err := os.Symlink(staleSock, symSock); err != nil {
		t.Fatal(err)
	}
	if _, err := callHubSocketWithUIDAndTimeout(symSock, hubControlRequest{Op: "ping"}, uint32(os.Geteuid()), time.Second); err == nil || !strings.Contains(err.Error(), "symlinked") {
		t.Errorf("callHubSocket(symlink) = %v, want symlink error", err)
	}
	regFile := filepath.Join(base, "plain-file")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := callHubSocketWithUIDAndTimeout(regFile, hubControlRequest{Op: "ping"}, uint32(os.Geteuid()), time.Second); err == nil || !strings.Contains(err.Error(), "not a Unix domain socket") {
		t.Errorf("callHubSocket(regular file) = %v, want non-socket error", err)
	}

	serveOne := func(t *testing.T, reply []byte) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "mock.sock")
		ul, lErr := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
		if lErr != nil {
			t.Fatal(lErr)
		}
		t.Cleanup(func() { closeIgnoreErr(ul) })
		go func() {
			c, aErr := ul.AcceptUnix()
			if aErr != nil {
				return
			}
			defer closeIgnoreErr(c)
			if _, rErr := io.ReadAll(c); rErr != nil {
				return
			}
			// Mock server ignores broken pipe when the client rejects oversized replies.
			_, _ = c.Write(reply)
		}()
		return p
	}

	overSock := serveOne(t, bytes.Repeat([]byte{'x'}, maxHubControlBytes+32))
	if _, err := callHubSocketWithUIDAndTimeout(overSock, hubControlRequest{Op: "ping"}, uint32(os.Geteuid()), time.Second); err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
		t.Errorf("callHubSocket(oversized response) = %v, want size limit error", err)
	}

	badJSONSock := serveOne(t, []byte("{not-json"))
	if _, err := callHubSocketWithUIDAndTimeout(badJSONSock, hubControlRequest{Op: "ping"}, uint32(os.Geteuid()), time.Second); err == nil || !strings.Contains(err.Error(), "invalid response") {
		t.Errorf("callHubSocket(invalid JSON response) = %v, want invalid response error", err)
	}

	emptyErrSock := serveOne(t, []byte(`{"ok":false}`))
	if _, err := callHubSocketWithUIDAndTimeout(emptyErrSock, hubControlRequest{Op: "ping"}, uint32(os.Geteuid()), time.Second); err == nil || !strings.Contains(err.Error(), "workspace hub rejected request") {
		t.Errorf("callHubSocket(ok:false empty error) = %v, want rejected request error", err)
	}
}

func TestOpenAndCreateRegularWithONoFollow(t *testing.T) {
	ctx := context.Background()
	srcDir, root := newTestFilteredRoot(t)
	existingPath := filepath.Join(srcDir, "existing.txt")
	if err := os.WriteFile(existingPath, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("existing.txt", filepath.Join(srcDir, "link.txt")); err != nil {
		t.Fatal(err)
	}

	if got := sanitizeOpenFlags(uint32(syscall.O_RDONLY|unix.O_NOFOLLOW), false); got&unix.O_NOFOLLOW != 0 {
		t.Fatalf("sanitizeOpenFlags retained O_NOFOLLOW: %#x", got)
	}

	// openRegularViaOPath succeeds with O_NOFOLLOW on a regular file and rejects a symlink with EPERM.
	fd, _, errno := openRegularViaOPath(root.root, "existing.txt", uint32(syscall.O_RDONLY|unix.O_NOFOLLOW), false, false)
	if errno != 0 {
		t.Fatalf("openRegularViaOPath(existing.txt, O_NOFOLLOW) = %v, want 0", errno)
	}
	closeFD(fd)
	if _, _, errno := openRegularViaOPath(root.root, "link.txt", uint32(syscall.O_RDONLY|unix.O_NOFOLLOW), false, false); errno != syscall.EPERM {
		t.Fatalf("openRegularViaOPath(link.txt, O_NOFOLLOW) = %v, want EPERM", errno)
	}

	// Open an existing regular file through filteredNode with O_NOFOLLOW.
	var eOut fuse.EntryOut
	existingIno, lErr := root.Lookup(ctx, "existing.txt", &eOut)
	if lErr != 0 {
		t.Fatalf("Lookup(existing.txt): %v", lErr)
	}
	root.AddChild("existing.txt", existingIno, true)
	fh, _, oErr := existingIno.Operations().(*filteredNode).Open(ctx, uint32(syscall.O_RDWR|unix.O_NOFOLLOW))
	if oErr != 0 {
		t.Fatalf("Open(existing.txt, O_RDWR|O_NOFOLLOW) = %v, want 0", oErr)
	}
	sf := fh.(*safeFile)
	defer releaseIgnoreErr(ctx, sf)
	buf := make([]byte, 16)
	res, rErr := sf.Read(ctx, buf, 0)
	if rErr != 0 {
		t.Fatalf("Read(existing.txt): %v", rErr)
	}
	data, st := res.Bytes(buf)
	if st != fuse.OK {
		t.Fatalf("res.Bytes(existing.txt): %v", st)
	}
	if string(data) != "hello" {
		t.Fatalf("Read(existing.txt) = %q, want %q", string(data), "hello")
	}

	// Create a new regular file through filteredNode with O_NOFOLLOW.
	createdIno, createdFH, _, cErr := root.Create(ctx, "created.txt", uint32(syscall.O_CREAT|syscall.O_EXCL|syscall.O_RDWR|unix.O_NOFOLLOW), 0o644, &eOut)
	if cErr != 0 {
		t.Fatalf("Create(created.txt, O_NOFOLLOW) = %v, want 0", cErr)
	}
	if createdIno == nil {
		t.Fatal("Create(created.txt, O_NOFOLLOW) returned nil inode")
	}
	createdSF := createdFH.(*safeFile)
	defer releaseIgnoreErr(ctx, createdSF)
	if _, wErr := createdSF.Write(ctx, []byte("world"), 0); wErr != 0 {
		t.Fatalf("Write(created.txt): %v", wErr)
	}
	gotOnDisk, err := os.ReadFile(filepath.Join(srcDir, "created.txt"))
	if err != nil {
		t.Fatalf("ReadFile(created.txt): %v", err)
	}
	if string(gotOnDisk) != "world" {
		t.Fatalf("created.txt content = %q, want %q", string(gotOnDisk), "world")
	}
}

func TestProtectedVCSHookPathsHgSlPijul(t *testing.T) {
	cases := []struct {
		rel  string
		want bool
	}{
		{".hg/sharedpath", true},
		{".hg/requires", true},
		{".HG/SharedPath", true},
		{".HG/REQUIRES", true},
		{"sub/.hg/sharedpath", true},
		{"sub/.hg/requires", true},
		{".hg/store/requires", false},
		{".hg/sub/sharedpath", false},
		{".sl/sharedpath", true},
		{".sl/requires", true},
		{".sl/sub/sharedpath", true},
		{".sl/sub/requires", true},
		{".sl/config", true},
		{".sl/hgrc", true},
		{".pijul/config", true},
		{".pijul/sub/config", true},
		{".pijul/hooks", true},
		{".pijul/hooks/pre-record", true},
		{".pijul/changes/abc", false},
		{".svn/hooks", true},
		{".svn/hooks/pre-commit", true},
		{".svn/config", false},
		{"sharedpath", false},
		{"requires", false},
		{"config", false},
	}
	for _, tc := range cases {
		if got := isProtectedVCSHookRelPath(tc.rel); got != tc.want {
			t.Errorf("isProtectedVCSHookRelPath(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

func TestCopyUnixStat(t *testing.T) {
	u := unix.Stat_t{
		Dev:     11,
		Ino:     22,
		Nlink:   3,
		Mode:    syscall.S_IFREG | 0o640,
		Uid:     1000,
		Gid:     1001,
		Rdev:    7,
		Size:    4096,
		Blksize: 512,
		Blocks:  8,
		Atim:    unix.Timespec{Sec: 100, Nsec: 101},
		Mtim:    unix.Timespec{Sec: 200, Nsec: 202},
		Ctim:    unix.Timespec{Sec: 300, Nsec: 303},
	}
	var st syscall.Stat_t
	copyUnixStat(&u, &st)

	if st.Dev != uint64(u.Dev) || st.Ino != u.Ino || st.Nlink != uint64(u.Nlink) ||
		st.Mode != u.Mode || st.Uid != u.Uid || st.Gid != u.Gid ||
		st.Rdev != uint64(u.Rdev) || st.Size != u.Size ||
		st.Blksize != int64(u.Blksize) || st.Blocks != u.Blocks ||
		st.Atim.Sec != u.Atim.Sec || st.Atim.Nsec != u.Atim.Nsec ||
		st.Mtim.Sec != u.Mtim.Sec || st.Mtim.Nsec != u.Mtim.Nsec ||
		st.Ctim.Sec != u.Ctim.Sec || st.Ctim.Nsec != u.Ctim.Nsec {
		t.Fatalf("copyUnixStat mismatch: got %+v, want fields matching %+v", st, u)
	}
}
