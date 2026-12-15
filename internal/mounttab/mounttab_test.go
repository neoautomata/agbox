package mounttab

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("simulated read error")
}

func TestUnescapeOctal(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/normal/path", "/normal/path"},
		{"/path/with\\040space/and\\011tab", "/path/with space/and\ttab"},
		{"/path/with\\134backslash/and\\012nl", "/path/with\\backslash/and\nnl"},
		{"/incomplete\\04", "/incomplete\\04"},
		{"/non_octal\\089", "/non_octal\\089"},
		{"/overflow\\400", "/overflow\\400"},
		{"/overflow\\777", "/overflow\\777"},
		{"/max_valid\\377", "/max_valid\xff"},
		{"/null_byte\\000", "/null_byte\x00"},
	}
	for _, tc := range cases {
		if got := UnescapeOctal(tc.in); got != tc.want {
			t.Errorf("UnescapeOctal(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseMountinfoAndQueries(t *testing.T) {
	longOpt := strings.Repeat("x", 100*1024)
	sample := `
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
89 22 0:45 / /home/alice/.local/share/agbox/run/100/m0 rw,nosuid,nodev - fuse.agboxfilter agboxfilter rw,user_id=1000,group_id=1000
90 22 0:46 / /home/alice/dir\040with\040space/m1 rw,nosuid - fuse.agboxfilter agboxfilter rw
91 22 0:47 / /home/alice/.local/share/agbox/run/1000/m0 rw - fuse.agboxfilter agboxfilter rw,` + longOpt + `
malformed line without separator
1 2 3 /only_four - ext4 /dev/sda1
22 1 8:1 / /mnt rw - only_one_post_field
22 1 8:1 / /mnt rw - 
`
	entries, err := ParseMountinfo(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseMountinfo failed: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("len(entries) = %d, want 4", len(entries))
	}
	if !IsMounted(entries, "/home/alice/.local/share/agbox/run/100/m0") {
		t.Errorf("expected m0 to be mounted")
	}
	if !IsMounted(entries, "/home/alice/dir with space/m1") {
		t.Errorf("expected octal-escaped mountpoint with spaces to be found")
	}
	if IsMounted(entries, "/nonexistent") || IsMounted(entries, "") {
		t.Errorf("unexpected mount match")
	}

	under100 := MountsUnder(entries, "/home/alice/.local/share/agbox/run/100")
	if len(under100) != 1 || under100[0] != "/home/alice/.local/share/agbox/run/100/m0" {
		t.Errorf("MountsUnder(/run/100) = %v", under100)
	}
	if all := MountsUnder(entries, "/"); len(all) != len(entries) {
		t.Errorf("MountsUnder(entries, \"/\") = %v, want %d entries", all, len(entries))
	}
	if none := MountsUnder(entries, ""); len(none) != 0 {
		t.Errorf("MountsUnder(entries, \"\") = %v, want empty", none)
	}

	if _, err := ParseMountinfo(failingReader{}); err == nil {
		t.Error("expected ParseMountinfo to propagate scanner read error")
	}

	if _, err := readMountinfoFile(filepath.Join(t.TempDir(), "missing-mountinfo")); err == nil {
		t.Error("expected error reading missing mountinfo file")
	}
}

type fakeController struct {
	mounts        []Entry
	listHook      func(call int) ([]Entry, error)
	signals       []syscall.Signal
	signaledPIDs  []int
	unmountCalls  []bool
	unmountedMPs  []string
	keepStubborn  bool
	failPolite    bool
	unmountErr    error
	listErr       error
	listErrOnCall int
	listCalls     int
}

func (f *fakeController) ListMounts() ([]Entry, error) {
	f.listCalls++
	if f.listHook != nil {
		return f.listHook(f.listCalls)
	}
	if f.listErr != nil && (f.listErrOnCall == 0 || f.listCalls >= f.listErrOnCall) {
		return nil, f.listErr
	}
	return append([]Entry(nil), f.mounts...), nil
}

func (f *fakeController) SignalPID(pid int, sig syscall.Signal) error {
	f.signaledPIDs = append(f.signaledPIDs, pid)
	f.signals = append(f.signals, sig)
	return nil
}

func (f *fakeController) Unmount(mp string, lazy bool) error {
	f.unmountCalls = append(f.unmountCalls, lazy)
	f.unmountedMPs = append(f.unmountedMPs, mp)
	if f.keepStubborn {
		return f.unmountErr
	}
	if f.failPolite && !lazy {
		return f.unmountErr
	}
	var next []Entry
	for _, e := range f.mounts {
		if e.MountPoint != mp {
			next = append(next, e)
		}
	}
	f.mounts = next
	return nil
}

func (f *fakeController) Sleep(time.Duration) {}

func TestTeardownFilterDirPoliteAndLazy(t *testing.T) {
	// Include '[' and ']' in directory path to guard against filepath.Glob pattern bugs.
	runDir := filepath.Join(t.TempDir(), "run-[1]", "1234")
	mp := filepath.Join(runDir, "m0")
	if err := os.MkdirAll(mp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "m0.pid"), []byte("4321\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Subdirectory ending in .pid, invalid .pid, negative .pid, and symlinked .pid are ignored safely.
	if err := os.MkdirAll(filepath.Join(runDir, "sub.pid"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "bad.pid"), []byte("not-a-pid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "neg.pid"), []byte("-9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "other.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsidePID := filepath.Join(t.TempDir(), "outside.pid")
	if err := os.WriteFile(outsidePID, []byte("9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePID, filepath.Join(runDir, "sym.pid")); err != nil {
		t.Fatal(err)
	}

	ctl := &fakeController{
		mounts:     []Entry{{MountPoint: mp, FSType: "fuse.agboxfilter"}},
		failPolite: true,
	}
	if err := TeardownFilterDir(runDir, ctl); err != nil {
		t.Fatalf("TeardownFilterDir failed: %v", err)
	}
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		t.Errorf("expected runDir to be removed after unmount, err = %v", err)
	}
	if len(ctl.signals) < 2 || ctl.signals[0] != syscall.SIGTERM || ctl.signals[1] != syscall.SIGKILL {
		t.Errorf("expected SIGTERM then SIGKILL escalation, got %v", ctl.signals)
	}
	if slices.Contains(ctl.signaledPIDs, 9999) {
		t.Error("expected symlinked .pid file not to be signaled")
	}

	// TeardownFilterDir on nonexistent directory succeeds cleanly as a no-op.
	missingDir := filepath.Join(t.TempDir(), "nonexistent-run")
	if err := TeardownFilterDir(missingDir, &fakeController{}); err != nil {
		t.Errorf("expected TeardownFilterDir on nonexistent dir to succeed, got %v", err)
	}
}

func TestTeardownFilterDirRefusesRemoveWhenStillMountedAndSymlinkAncestors(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realRoot := filepath.Join(base, "real")
	symRoot := filepath.Join(base, "sym")
	if err := os.MkdirAll(realRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realRoot, symRoot); err != nil {
		t.Fatal(err)
	}

	// Create run directory under realRoot, while caller passes path via symRoot.
	realRunDir := filepath.Join(realRoot, "run", "5678")
	realMP := filepath.Join(realRunDir, "m0")
	if err := os.MkdirAll(realMP, 0o700); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(realMP, "precious_host_file.txt")
	if err := os.WriteFile(canary, []byte("do-not-delete"), 0o600); err != nil {
		t.Fatal(err)
	}

	symRunDir := filepath.Join(symRoot, "run", "5678")
	// Kernel mountinfo records the canonical path realMP, while TeardownFilterDir receives symRunDir.
	ctl := &fakeController{
		mounts:       []Entry{{MountPoint: realMP, FSType: "fuse.agboxfilter"}},
		keepStubborn: true,
	}
	err = TeardownFilterDir(symRunDir, ctl)
	if err == nil || !strings.Contains(err.Error(), "refusing to remove") {
		t.Fatalf("expected refusal error when canonical mount stays active, got %v", err)
	}
	if _, err := os.Stat(canary); err != nil {
		t.Fatalf("canary file inside stubborn canonical mount was deleted: %v", err)
	}

	// Direct symlink target for UnmountFilterDir, TeardownFilterDir, and IsPathMounted is rejected.
	directSym := filepath.Join(base, "direct-sym")
	if err := os.Symlink(realRunDir, directSym); err != nil {
		t.Fatal(err)
	}
	if err := UnmountFilterDir(directSym, &fakeController{}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected UnmountFilterDir to reject direct symlink, got %v", err)
	}
	if err := TeardownFilterDir(directSym, &fakeController{}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected TeardownFilterDir to reject direct symlink, got %v", err)
	}
	if _, err := IsPathMounted(directSym); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected IsPathMounted to reject direct symlink, got %v", err)
	}
}

func TestUnmountFilterDirPreservesMetadataAndHandlesListMountErrors(t *testing.T) {
	sockBase, sErr := os.MkdirTemp("", "mtsock-")
	if sErr != nil {
		t.Fatal(sErr)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(sockBase); err != nil {
			t.Errorf("RemoveAll(%q): %v", sockBase, err)
		}
	})
	sockBase, err := filepath.EvalSymlinks(sockBase)
	if err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(sockBase, "f1")
	mp := filepath.Join(runDir, "m0")
	if err := os.MkdirAll(mp, 0o700); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(runDir, "m0.pid")
	suspendedPath := filepath.Join(runDir, "suspended")
	if err := os.WriteFile(pidPath, []byte("4321\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(suspendedPath, []byte("{\"sandbox\":\"agbox-feat1\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(runDir, "ws.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(%q): %v", sockPath, err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatalf("Close(%q): %v", sockPath, err)
	}
	remoteSockPath := filepath.Join(runDir, "remote.sock")
	rln, err := net.Listen("unix", remoteSockPath)
	if err != nil {
		t.Fatalf("net.Listen(%q): %v", remoteSockPath, err)
	}
	rln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := rln.Close(); err != nil {
		t.Fatalf("Close(%q): %v", remoteSockPath, err)
	}
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("expected stale ws.sock to exist before unmount: %v", err)
	}
	if _, err := os.Lstat(remoteSockPath); err != nil {
		t.Fatalf("expected stale remote.sock to exist before unmount: %v", err)
	}

	ctl := &fakeController{
		mounts: []Entry{{MountPoint: mp, FSType: "fuse.agboxfilter"}},
	}
	if err := UnmountFilterDir(runDir, ctl); err != nil {
		t.Fatalf("UnmountFilterDir failed: %v", err)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Errorf("expected m0.pid to be deleted, err = %v", err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Errorf("expected ws.sock to be deleted, err = %v", err)
	}
	if _, err := os.Lstat(remoteSockPath); !os.IsNotExist(err) {
		t.Errorf("expected remote.sock to be deleted, err = %v", err)
	}
	if _, err := os.Stat(suspendedPath); err != nil {
		t.Errorf("expected suspended metadata to remain intact, err = %v", err)
	}

	// ListMounts initial error and final verification error propagate cleanly.
	errCtlInitial := &fakeController{listErr: errors.New("mountinfo read failed")}
	if err := UnmountFilterDir(runDir, errCtlInitial); err == nil {
		t.Error("expected UnmountFilterDir to fail when initial ListMounts fails")
	}
	errCtlFinal := &fakeController{
		mounts:        []Entry{{MountPoint: mp, FSType: "fuse.agboxfilter"}},
		listErr:       errors.New("final mountinfo read failed"),
		listErrOnCall: 3,
	}
	if err := UnmountFilterDir(runDir, errCtlFinal); err == nil {
		t.Error("expected UnmountFilterDir to fail when final ListMounts fails")
	}
}

func TestReverseOrderNestedUnmount(t *testing.T) {
	parent := "/run/test1/m0"
	child := "/run/test1/m0/nested"
	ctl := &fakeController{
		mounts: []Entry{
			{MountPoint: parent, FSType: "fuse.agboxfilter"},
			{MountPoint: child, FSType: "fuse.agboxfilter"},
		},
	}
	if err := UnmountFilterDir("/run/test1", ctl); err != nil {
		t.Fatalf("UnmountFilterDir failed: %v", err)
	}
	if len(ctl.unmountedMPs) != 2 {
		t.Fatalf("expected 2 unmount calls, got %d", len(ctl.unmountedMPs))
	}
	if ctl.unmountedMPs[0] != child || ctl.unmountedMPs[1] != parent {
		t.Errorf("expected reverse unmount order [%s, %s], got %v", child, parent, ctl.unmountedMPs)
	}
}

func TestIsFilterCmdlineAndOSControllerDI(t *testing.T) {
	validProdCases := [][]byte{
		[]byte("/usr/local/bin/agbox\x00__filter\x00-src\x00/a\x00-mnt\x00/b\x00"),
		[]byte("/home/alice/.local/bin/agbox\x00__filter"),
		[]byte("agbox\x00__filter"),
	}
	for _, raw := range validProdCases {
		if !IsFilterCmdline(raw) {
			t.Errorf("expected %q to match production __filter cmdline", string(raw))
		}
	}

	// Production IsFilterCmdline rejects *.test binaries, whereas allowTestBin=true accepts them.
	for _, testBinRaw := range [][]byte{
		[]byte("/tmp/mounttab.test\x00__filter\x00-mnt\x00/run/sbx1/ws"),
		[]byte("cli.test\x00__filter\x00"),
	} {
		if IsFilterCmdline(testBinRaw) {
			t.Errorf("expected production IsFilterCmdline to reject test binary %q", string(testBinRaw))
		}
		if !isFilterCmdline(testBinRaw, true) {
			t.Errorf("expected allowTestBin=true to accept %q", string(testBinRaw))
		}
	}

	invalidCases := [][]byte{
		nil,
		[]byte(""),
		[]byte("\x00"),
		[]byte("agbox"),
		[]byte("agbox\x00"),
		[]byte("agbox\x00run"),
		[]byte("agbox\x00__filter_extra"),
		[]byte("\x00__filter"),
		[]byte("/bin/bash\x00__filter"),
		[]byte("/usr/bin/python3\x00__filter"),
		[]byte("agbox \x00__filter"),
		[]byte("agbox\t\x00__filter"),
		[]byte("bad\x01cmd\x00__filter"),
		[]byte("/usr/bin/bash\x00-l\x00"),
		[]byte("/usr/local/bin/agbox\x00run\x00__filter\x00"),
	}
	for _, nonFilter := range invalidCases {
		if IsFilterCmdline(nonFilter) {
			t.Errorf("expected %q not to match __filter cmdline", string(nonFilter))
		}
	}

	// SignalPID and signalRecordedPIDs verify the -mnt directory prefix in cmdline.
	runDir1 := filepath.Join(t.TempDir(), "run", "sbx1")
	if err := os.MkdirAll(runDir1, 0o700); err != nil {
		t.Fatal(err)
	}
	runDir1Real, err := filepath.EvalSymlinks(runDir1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir1Real, "ws.pid"), []byte("101\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir1Real, "other.pid"), []byte("202\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var killed []int
	pid101Dead := false
	diCtl := OSController{
		AllowTestBinary: true,
		ReadCmdline: func(pid int) ([]byte, error) {
			switch pid {
			case 101:
				if pid101Dead {
					return nil, os.ErrNotExist
				}
				return []byte("/tmp/agbox.test\x00__filter\x00-hub\x00-mnt=" + filepath.Join(runDir1Real, "ws") + "\x00"), nil
			case 202:
				// PID reused by another sandbox's FUSE daemon!
				return []byte("/usr/local/bin/agbox\x00__filter\x00-hub\x00--mnt\x00/other/run/sbx2/ws\x00"), nil
			case 303:
				return nil, syscall.ESRCH
			case 404:
				return nil, syscall.EACCES
			default:
				return nil, os.ErrNotExist
			}
		},
		KillPID: func(pid int, sig syscall.Signal) error {
			if sig == 0 {
				if pid == 101 && pid101Dead {
					return syscall.ESRCH
				}
				return nil
			}
			killed = append(killed, pid)
			if pid == 101 && sig == syscall.SIGTERM {
				pid101Dead = true
			}
			return nil
		},
	}
	if err := UnmountFilterDir(runDir1Real, diCtl); err != nil {
		t.Fatalf("UnmountFilterDir with DI OSController failed: %v", err)
	}
	if !slices.Equal(killed, []int{101}) {
		t.Errorf("killed PIDs = %v, want only [101] (PID 202 belongs to sbx2)", killed)
	}
	pid101Dead = false

	// Direct SignalPID and signalPIDForDir edge cases: pid <= 0, ESRCH/EACCES from ReadCmdline, ESRCH/EPERM from KillPID, non-filter process.
	if err := diCtl.SignalPID(0, syscall.SIGTERM); err != nil {
		t.Errorf("SignalPID(0) = %v", err)
	}
	if err := diCtl.SignalPID(303, syscall.SIGTERM); err != nil {
		t.Errorf("SignalPID(ESRCH) = %v", err)
	}
	if err := diCtl.signalPIDForDir(404, runDir1Real, runDir1Real, syscall.SIGTERM); !errors.Is(err, syscall.EACCES) {
		t.Errorf("signalPIDForDir(EACCES) = %v, want syscall.EACCES", err)
	}
	esrchKillCtl := OSController{
		AllowTestBinary: true,
		ReadCmdline:     diCtl.ReadCmdline,
		KillPID: func(int, syscall.Signal) error {
			return syscall.ESRCH
		},
	}
	if err := esrchKillCtl.signalPIDForDir(101, runDir1Real, runDir1Real, syscall.SIGTERM); err != nil {
		t.Errorf("signalPIDForDir(KillPID ESRCH) = %v, want nil", err)
	}
	epermKillCtl := OSController{
		AllowTestBinary: true,
		ReadCmdline:     diCtl.ReadCmdline,
		KillPID: func(int, syscall.Signal) error {
			return syscall.EPERM
		},
	}
	if err := epermKillCtl.signalPIDForDir(101, runDir1Real, runDir1Real, syscall.SIGTERM); !errors.Is(err, syscall.EPERM) {
		t.Errorf("signalPIDForDir(KillPID EPERM) = %v, want syscall.EPERM", err)
	}
	var osCtl OSController
	if err := osCtl.SignalPID(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("OSController.SignalPID on non-filter process returned error: %v", err)
	}

	// Verify OSController.Unmount paths: fusermount3 success, fusermount fallback, syscall fallback success, and syscall errors with and without stderr detail.
	var firstTryCalls [][]string
	firstTryCtl := OSController{
		RunCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
			firstTryCalls = append(firstTryCalls, append([]string{name}, args...))
			return nil, nil
		},
		UnmountSyscall: func(string, int) error {
			t.Error("UnmountSyscall must not run when fusermount3 succeeds")
			return nil
		},
	}
	if err := firstTryCtl.Unmount("/run/sbx/m0", false); err != nil {
		t.Fatalf("firstTryCtl.Unmount failed: %v", err)
	}
	if len(firstTryCalls) != 1 || !slices.Equal(firstTryCalls[0], []string{"fusermount3", "-u", "--", "/run/sbx/m0"}) {
		t.Errorf("unexpected first-try invocations: %v", firstTryCalls)
	}

	var cmdInvocations [][]string
	unmountCtl := OSController{
		RunCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmdInvocations = append(cmdInvocations, append([]string{name}, args...))
			if name == "fusermount" {
				return nil, nil
			}
			return []byte("fusermount3: busy"), errors.New("exit 1")
		},
	}
	if err := unmountCtl.Unmount("/run/sbx/-weird", false); err != nil {
		t.Fatalf("unmountCtl.Unmount failed: %v", err)
	}
	if len(cmdInvocations) != 2 || !slices.Equal(cmdInvocations[0], []string{"fusermount3", "-u", "--", "/run/sbx/-weird"}) {
		t.Errorf("unexpected unmount invocations: %v", cmdInvocations)
	}

	syscallOKCalled := false
	syscallOKCtl := OSController{
		RunCommand: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, errors.New("not found")
		},
		UnmountSyscall: func(target string, flags int) error {
			syscallOKCalled = true
			if target != "/run/sbx/m0" || flags != 0 {
				t.Errorf("unexpected UnmountSyscall(%q, %d)", target, flags)
			}
			return nil
		},
	}
	if err := syscallOKCtl.Unmount("/run/sbx/m0", false); err != nil || !syscallOKCalled {
		t.Errorf("syscallOKCtl.Unmount = %v (called=%v), want nil and called=true", err, syscallOKCalled)
	}

	failAllCtl := OSController{
		RunCommand: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("device or resource busy"), errors.New("exit 1")
		},
		UnmountSyscall: func(_ string, flags int) error {
			if flags != syscall.MNT_DETACH {
				t.Errorf("expected MNT_DETACH on lazy unmount, got %d", flags)
			}
			return syscall.EPERM
		},
	}
	if err := failAllCtl.Unmount("/run/sbx/m0", true); err == nil || !errors.Is(err, syscall.EPERM) || !strings.Contains(err.Error(), "device or resource busy") {
		t.Errorf("expected wrapped EPERM with fusermount detail, got %v", err)
	}

	failNoDetailCtl := OSController{
		RunCommand: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, errors.New("exit 1")
		},
		UnmountSyscall: func(_ string, _ int) error {
			return syscall.EINVAL
		},
	}
	if err := failNoDetailCtl.Unmount("/run/sbx/m0", false); !errors.Is(err, syscall.EINVAL) || strings.Contains(err.Error(), "()") {
		t.Errorf("expected raw syscall.EINVAL without empty detail parens, got %v", err)
	}

	// Unsafe relative, root, and empty paths must be rejected by both UnmountFilterDir and TeardownFilterDir.
	unsafeDirs := []string{"", ".", "..", "../..", "run/m0", "relative/path", "/"}
	for _, unsafeDir := range unsafeDirs {
		if err := UnmountFilterDir(unsafeDir, &fakeController{}); err == nil {
			t.Errorf("expected UnmountFilterDir(%q) to fail", unsafeDir)
		}
		if err := TeardownFilterDir(unsafeDir, &fakeController{}); err == nil {
			t.Errorf("expected TeardownFilterDir(%q) to fail", unsafeDir)
		}
	}
}

func TestReadCurrentAndHostMounts(t *testing.T) {
	var ctl OSController
	entries, err := ctl.ListMounts()
	if err != nil {
		t.Fatalf("ListMounts failed: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected ListMounts to return at least one mount entry")
	}

	mounted, err := IsPathMounted("/")
	if err != nil {
		t.Fatalf("IsPathMounted(\"/\") failed: %v", err)
	}
	if !mounted {
		t.Error("expected IsPathMounted(\"/\") to return true")
	}
	if mountedEmpty, err := IsPathMounted(""); err != nil || mountedEmpty {
		t.Errorf("IsPathMounted(\"\") = (%v, %v), want (false, nil)", mountedEmpty, err)
	}
	unmountedDir := t.TempDir()
	if mountedTmp, err := IsPathMounted(unmountedDir); err != nil || mountedTmp {
		t.Errorf("IsPathMounted(%q) = (%v, %v), want (false, nil)", unmountedDir, mountedTmp, err)
	}
}

func TestReadPIDFileNoFollowDoesNotBlockOnFIFO(t *testing.T) {
	base := t.TempDir()
	filterDir := filepath.Join(base, "run-fifo")
	if err := os.MkdirAll(filterDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fifoPID := filepath.Join(filterDir, "ws.pid")
	if err := syscall.Mkfifo(fifoPID, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- TeardownFilterDir(filterDir, &fakeController{})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("TeardownFilterDir with FIFO pidfile failed: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("TeardownFilterDir blocked on FIFO pidfile")
	}
	if _, err := os.Stat(filterDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected filterDir removed, stat err = %v", err)
	}
}

func TestExtractFilterMountArgParsing(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "repeated -mnt uses last value",
			args: []string{"-mnt", "/first", "-mnt=/second", "--mnt", "/third", ""},
			want: "/third",
		},
		{
			name: "stops at double dash",
			args: []string{"-mnt", "/before", "--", "-mnt", "/after", ""},
			want: "/before",
		},
		{
			name: "double dash before any -mnt yields empty",
			args: []string{"--", "-mnt", "/after", ""},
			want: "",
		},
		{
			name: "skips value of -src even when value looks like -mnt",
			args: []string{"-src", "-mnt", "-mnt", "/real/mnt", ""},
			want: "/real/mnt",
		},
		{
			name: "skips other value flags and keeps bool flags single-token",
			args: []string{"-hub", "-sock", "-mnt=/fake", "-map-guest-ids", "-spec-fd", "3", "-guest-uid", "1000", "-guest-gid", "1000", "--mnt=/real/hub", ""},
			want: "/real/hub",
		},
		{
			name: "stops at positional argument",
			args: []string{"positional", "-mnt", "/ignored", ""},
			want: "",
		},
		{
			name: "equals form on value flag does not consume next flag",
			args: []string{"-src=/host/dir", "-mnt", "/target/mnt", ""},
			want: "/target/mnt",
		},
		{
			name: "exact remote bridge daemon cmdline",
			args: []string{"-bridge", "-mnt", "/run/sbx1/remote", "-sock", "/run/sbx1/remote.sock", "-guest-uid", "1000", "-guest-gid", "1000", ""},
			want: "/run/sbx1/remote",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractFilterMountArg(tc.args); got != tc.want {
				t.Errorf("extractFilterMountArg(%v) = %q, want %q", tc.args, got, tc.want)
			}
		})
	}

	bridgeCmdline := []byte("/usr/local/bin/agbox\x00__filter\x00-bridge\x00-mnt\x00/run/sbx1/remote\x00-sock\x00/run/sbx1/remote.sock\x00-guest-uid\x001000\x00-guest-gid\x001000\x00")
	if !isFilterCmdlineForDir(bridgeCmdline, "/run/sbx1", "/run/sbx1", false) {
		t.Error("expected bridge daemon cmdline to match /run/sbx1")
	}
	if isFilterCmdlineForDir(bridgeCmdline, "/run/sbx2", "/run/sbx2", false) {
		t.Error("expected bridge daemon cmdline not to match /run/sbx2")
	}
}

func TestReadPIDFileNoFollowChecks(t *testing.T) {
	dir := t.TempDir()
	validPID := filepath.Join(dir, "ws.pid")
	if err := os.WriteFile(validPID, []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pid, ok := readPIDFileNoFollow(validPID); !ok || pid != 4242 {
		t.Fatalf("readPIDFileNoFollow(valid) = (%d, %v), want (4242, true)", pid, ok)
	}

	// Reject PID files owned by another UID.
	foreignUID := uint32(os.Geteuid()) + 1
	if pid, ok := readPIDFileNoFollowForUID(validPID, foreignUID); ok || pid != 0 {
		t.Errorf("readPIDFileNoFollowForUID(foreign UID) = (%d, %v), want (0, false)", pid, ok)
	}

	// Reject symlink, directory, zero/negative, non-numeric, and missing paths.
	symPID := filepath.Join(dir, "sym.pid")
	if err := os.Symlink(validPID, symPID); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(dir, "dir.pid")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	zeroPID := filepath.Join(dir, "zero.pid")
	if err := os.WriteFile(zeroPID, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badPID := filepath.Join(dir, "bad.pid")
	if err := os.WriteFile(badPID, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{symPID, subDir, zeroPID, badPID, filepath.Join(dir, "missing.pid")} {
		if pid, ok := readPIDFileNoFollow(p); ok || pid != 0 {
			t.Errorf("readPIDFileNoFollow(%q) = (%d, %v), want (0, false)", p, pid, ok)
		}
	}
}

func TestTeardownFilterDirFinalListMountsAndReappearingMount(t *testing.T) {
	// Final verification ListMounts failure in TeardownFilterDir preserves the directory.
	dirErr := filepath.Join(t.TempDir(), "run-err")
	if err := os.MkdirAll(dirErr, 0o700); err != nil {
		t.Fatal(err)
	}
	errCtl := &fakeController{
		listErr:       errors.New("final verify failed"),
		listErrOnCall: 4, // UnmountFilterDir uses 3 ListMounts calls when empty, TeardownFilterDir makes the 4th.
	}
	err := TeardownFilterDir(dirErr, errCtl)
	if err == nil || !strings.Contains(err.Error(), "verify mount table") {
		t.Fatalf("TeardownFilterDir final ListMounts error = %v, want verify mount table error", err)
	}
	if _, statErr := os.Stat(dirErr); statErr != nil {
		t.Errorf("expected dirErr to remain intact after final ListMounts error: %v", statErr)
	}

	// Reappearing single mount in TeardownFilterDir refuses deletion with singular wording.
	dirOne := filepath.Join(t.TempDir(), "run-reappear-1")
	mp1 := filepath.Join(dirOne, "m0")
	if err := os.MkdirAll(mp1, 0o700); err != nil {
		t.Fatal(err)
	}
	reappearOneCtl := &fakeController{
		listHook: func(call int) ([]Entry, error) {
			if call >= 4 {
				return []Entry{{MountPoint: mp1, FSType: "fuse.agboxfilter"}}, nil
			}
			return nil, nil
		},
	}
	err = TeardownFilterDir(dirOne, reappearOneCtl)
	if err == nil || !strings.Contains(err.Error(), "1 mount remains active") {
		t.Fatalf("TeardownFilterDir reappearing 1 mount = %v, want singular refusal", err)
	}
	if _, statErr := os.Stat(dirOne); statErr != nil {
		t.Errorf("expected dirOne to remain intact when mount reappears: %v", statErr)
	}

	// Reappearing multiple mounts use plural wording and preserve the directory.
	dirTwo := filepath.Join(t.TempDir(), "run-reappear-2")
	mpA := filepath.Join(dirTwo, "m0")
	mpB := filepath.Join(dirTwo, "m1")
	if err := os.MkdirAll(mpA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(mpB, 0o700); err != nil {
		t.Fatal(err)
	}
	reappearTwoCtl := &fakeController{
		listHook: func(call int) ([]Entry, error) {
			if call >= 4 {
				return []Entry{
					{MountPoint: mpA, FSType: "fuse.agboxfilter"},
					{MountPoint: mpB, FSType: "fuse.agboxfilter"},
				}, nil
			}
			return nil, nil
		},
	}
	err = TeardownFilterDir(dirTwo, reappearTwoCtl)
	if err == nil || !strings.Contains(err.Error(), "2 mounts remain active") {
		t.Fatalf("TeardownFilterDir reappearing 2 mounts = %v, want plural refusal", err)
	}
	if _, statErr := os.Stat(dirTwo); statErr != nil {
		t.Errorf("expected dirTwo to remain intact when mounts reappear: %v", statErr)
	}
}

func TestUnmountFilterDirErrorReportingAndPluralization(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run1")
	mp1 := filepath.Join(runDir, "m0")
	mp2 := filepath.Join(runDir, "m1")
	if err := os.MkdirAll(mp1, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(mp2, 0o700); err != nil {
		t.Fatal(err)
	}

	// Single active mount uses singular wording and wraps the last unmount error.
	singleCtl := &fakeController{
		mounts:       []Entry{{MountPoint: mp1, FSType: "fuse.agboxfilter"}},
		keepStubborn: true,
		unmountErr:   syscall.EBUSY,
	}
	err := UnmountFilterDir(runDir, singleCtl)
	if err == nil {
		t.Fatal("expected error when 1 mount remains active")
	}
	if !strings.Contains(err.Error(), "1 mount remains active") {
		t.Errorf("expected singular message, got %v", err)
	}
	if !errors.Is(err, syscall.EBUSY) {
		t.Errorf("expected wrapped syscall.EBUSY, got %v", err)
	}

	// Multiple active mounts use plural wording without trailing error when Unmount returns nil.
	multiCtl := &fakeController{
		mounts: []Entry{
			{MountPoint: mp1, FSType: "fuse.agboxfilter"},
			{MountPoint: mp2, FSType: "fuse.agboxfilter"},
		},
		keepStubborn: true,
	}
	err = UnmountFilterDir(runDir, multiCtl)
	if err == nil {
		t.Fatal("expected error when 2 mounts remain active")
	}
	if !strings.Contains(err.Error(), "2 mounts remain active") {
		t.Errorf("expected plural message, got %v", err)
	}
}

func TestParseMountinfoZeroOptionalFieldsAndSymlinkAncestorMountsUnder(t *testing.T) {
	// Zero optional fields between mount options and " - ".
	line := "36 35 98:0 / /mnt/plain rw,noatime - ext4 /dev/root rw\n"
	entries, err := ParseMountinfo(strings.NewReader(line))
	if err != nil {
		t.Fatalf("ParseMountinfo failed: %v", err)
	}
	if len(entries) != 1 || entries[0].MountPoint != "/mnt/plain" || entries[0].FSType != "ext4" || entries[0].Source != "/dev/root" {
		t.Fatalf("unexpected entry with zero optional fields: %+v", entries)
	}

	// MountsUnder finds mounts recorded under canonical path when queried through a symlinked ancestor.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realRoot := filepath.Join(base, "real-root")
	symRoot := filepath.Join(base, "sym-root")
	if err := os.MkdirAll(filepath.Join(realRoot, "run", "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realRoot, symRoot); err != nil {
		t.Fatal(err)
	}
	canonicalMP := filepath.Join(realRoot, "run", "a", "ws")
	mountEntries := []Entry{{MountPoint: canonicalMP, FSType: "fuse.agboxhub"}}

	found := MountsUnder(mountEntries, filepath.Join(symRoot, "run", "a"))
	if !slices.Equal(found, []string{canonicalMP}) {
		t.Errorf("MountsUnder(symlinked ancestor) = %v, want [%s]", found, canonicalMP)
	}
}

func TestResolvePathWithAncestorRelativeDanglingUnderSymlinkedParent(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realConfig := filepath.Join(base, "store", "links")
	realRunRoot := filepath.Join(base, "store", "runs")
	for _, d := range []string{realConfig, realRunRoot} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(realConfig, filepath.Join(base, "sym-links")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../runs/missing-run", filepath.Join(realConfig, "active")); err != nil {
		t.Fatal(err)
	}

	query := filepath.Join(base, "sym-links", "active", "ws")
	want := filepath.Join(realRunRoot, "missing-run", "ws")
	if got := resolvePathWithAncestor(query); got != want {
		t.Errorf("resolvePathWithAncestor(%q) = %q, want %q", query, got, want)
	}

	entries := []Entry{{MountPoint: want, FSType: "fuse.agboxhub"}}
	if !IsMounted(entries, query) {
		t.Errorf("IsMounted(%q) = false, want true", query)
	}
	found := MountsUnder(entries, filepath.Join(base, "sym-links", "active"))
	if !slices.Equal(found, []string{want}) {
		t.Errorf("MountsUnder = %v, want [%s]", found, want)
	}
}

func TestUnmountFilterDirWaitsForFilterPIDsAndEscalatesToSIGKILL(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run", "sbx-wait")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runDirReal, err := filepath.EvalSymlinks(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDirReal, "proxy.pid"), []byte("515\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	alive := true
	var sigs []syscall.Signal
	var polls int
	ctl := OSController{
		ReadCmdline: func(pid int) ([]byte, error) {
			if pid == 515 && alive {
				return []byte("/usr/local/bin/agbox\x00__filter\x00-proxy\x00-mnt\x00" + filepath.Join(runDirReal, "proxy") + "\x00"), nil
			}
			return nil, os.ErrNotExist
		},
		KillPID: func(pid int, sig syscall.Signal) error {
			if pid != 515 {
				return syscall.ESRCH
			}
			if sig == 0 {
				polls++
				if !alive {
					return syscall.ESRCH
				}
				return nil
			}
			sigs = append(sigs, sig)
			if sig == syscall.SIGKILL {
				alive = false
			}
			return nil
		},
	}
	if err := UnmountFilterDir(runDirReal, ctl); err != nil {
		t.Fatalf("UnmountFilterDir: %v", err)
	}
	if !slices.Equal(sigs, []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL}) {
		t.Fatalf("signals sent = %v, want [SIGTERM SIGKILL]", sigs)
	}
	if polls < 20 {
		t.Fatalf("expected at least 20 liveness polls before SIGKILL escalation, got %d", polls)
	}
	if alive {
		t.Fatal("expected PID 515 to be marked dead after SIGKILL")
	}
}
