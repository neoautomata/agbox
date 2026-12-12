package remotebridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agbox/internal/remoteproto"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"
)

func closeTestBridge(t *testing.T, b *Bridge) {
	t.Helper()
	if err := b.Close(); err != nil {
		t.Errorf("close bridge: %v", err)
	}
}

func closeTestConn(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close connection: %v", err)
	}
}

// closeTestFD closes a test file descriptor after a failed assertion or cleanup.
// The helper ignores close errors because tests handle prior checks directly.
func closeTestFD(fd int) {
	// Teardown ignores close errors on test file descriptors.
	_ = unix.Close(fd)
}

// closeIgnoreTestErr closes a test handle during failure cleanup.
// The helper ignores close errors because the caller already failed the test.
func closeIgnoreTestErr(c io.Closer) {
	if c != nil {
		// Failure cleanup ignores close errors before test termination.
		_ = c.Close()
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return raw
}

// makeMinimalStaticELF builds a minimal valid 64-bit little-endian static ELF header (no PT_INTERP).
func makeMinimalStaticELF(withInterp bool) []byte {
	buf := make([]byte, 256)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = 2                                    // ELFCLASS64
	buf[5] = 1                                    // ELFDATA2LSB
	buf[6] = 1                                    // EV_CURRENT
	binary.LittleEndian.PutUint16(buf[16:18], 2)  // ET_EXEC
	binary.LittleEndian.PutUint16(buf[18:20], 62) // EM_X86_64
	binary.LittleEndian.PutUint32(buf[20:24], 1)  // EV_CURRENT
	binary.LittleEndian.PutUint64(buf[32:40], 64) // e_phoff
	binary.LittleEndian.PutUint16(buf[52:54], 64) // e_ehsize
	binary.LittleEndian.PutUint16(buf[54:56], 56) // e_phentsize
	binary.LittleEndian.PutUint16(buf[56:58], 1)  // e_phnum
	pType := uint32(1)                            // PT_LOAD
	if withInterp {
		pType = 3 // PT_INTERP
	}
	binary.LittleEndian.PutUint32(buf[64:68], pType)
	return buf
}

func TestCheckStaticELF(t *testing.T) {
	staticELF := makeMinimalStaticELF(false)
	if err := CheckStaticELF(bytes.NewReader(staticELF)); err != nil {
		t.Fatalf("expected static ELF to pass: %v", err)
	}
	dynELF := makeMinimalStaticELF(true)
	if err := CheckStaticELF(bytes.NewReader(dynELF)); err == nil || !strings.Contains(err.Error(), "static agbox binary") {
		t.Fatalf("expected dynamic ELF rejection, got %v", err)
	}
	if err := CheckStaticELF(bytes.NewReader([]byte("not an elf"))); err == nil {
		t.Fatal("expected non-ELF rejection")
	}
}

func TestBridgeSlotCapsHandleRevocationAndTTL(t *testing.T) {
	staticELF := makeMinimalStaticELF(false)
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	b, err := New(Options{
		ClientReader:     bytes.NewReader(staticELF),
		ClientSize:       int64(len(staticELF)),
		RequireStaticELF: true,
		DenyJitterMin:    time.Millisecond,
		DenyJitterMax:    2 * time.Millisecond,
		DraftTTL:         30 * time.Second,
		DoneTTL:          60 * time.Second,
		RatePerSec:       100,
		RateBurst:        100,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	defer closeTestBridge(t, b)

	// Invalid slot ID rejected.
	if _, _, errno := b.createSlot("not-hex"); errno != syscall.EINVAL {
		t.Fatalf("expected EINVAL for bad slot ID, got %v", errno)
	}

	// Enforce 4-slot cap across ALL states at Create().
	ids := []string{
		"00000000000000000000000000000001",
		"00000000000000000000000000000002",
		"00000000000000000000000000000003",
		"00000000000000000000000000000004",
	}
	var handles []*reqFileHandle
	for _, id := range ids {
		sl, h, errno := b.createSlot(id)
		if errno != 0 {
			t.Fatalf("createSlot(%s) failed: %v", id, errno)
		}
		if sl.doneIno == 0 || sl.doneIno == sl.respIno || sl.doneIno == sl.ino {
			t.Fatalf("expected distinct dedicated doneIno, got ino=%d doneIno=%d respIno=%d", sl.ino, sl.doneIno, sl.respIno)
		}
		handles = append(handles, h)
	}
	// Duplicate ID rejected with EEXIST.
	if _, _, errno := b.createSlot(ids[0]); errno != syscall.EEXIST {
		t.Fatalf("expected EEXIST for duplicate slot ID, got %v", errno)
	}
	if _, _, errno := b.createSlot("00000000000000000000000000000005"); errno != syscall.EAGAIN {
		t.Fatalf("expected EAGAIN on 5th slot, got %v", errno)
	}

	// Sparse/non-sequential write rejected.
	if _, errno := b.writeSlot(handles[0], []byte("abc"), 10); errno != syscall.EINVAL {
		t.Fatalf("expected EINVAL for sparse offset write, got %v", errno)
	}

	// Oversize write rejected with EFBIG.
	huge := make([]byte, remoteproto.MaxBridgeReqBytes+1)
	if _, errno := b.writeSlot(handles[0], huge, 0); errno != syscall.EFBIG {
		t.Fatalf("expected EFBIG for oversized request, got %v", errno)
	}

	// Valid fchmod on an active draft slot succeeds with or without FATTR_FH and keeps mode 0200.
	var attrOut fuse.AttrOut
	if errno := handles[0].Setattr(context.Background(), &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MODE, Mode: 0o600},
	}, &attrOut); errno != 0 || attrOut.Mode != fuse.S_IFREG|0o200 || attrOut.Nlink != 1 {
		t.Fatalf("expected draft handle fchmod to succeed with mode 0200, got errno=%v attr=%+v", errno, attrOut)
	}
	if errno := (&reqFileNode{b: b, id: ids[0]}).Setattr(context.Background(), nil, &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MODE, Mode: 0o600},
	}, &attrOut); errno != 0 || attrOut.Mode != fuse.S_IFREG|0o200 || attrOut.Nlink != 1 {
		t.Fatalf("expected draft node fchmod (nil fh) to succeed with mode 0200, got errno=%v attr=%+v", errno, attrOut)
	}
	// Setuid, chown, and non-zero truncate fail with EPERM.
	if errno := handles[0].Setattr(context.Background(), &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MODE, Mode: syscall.S_ISUID | 0o600},
	}, &attrOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for setuid fchmod, got %v", errno)
	}
	if errno := handles[0].Setattr(context.Background(), &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_UID, Owner: fuse.Owner{Uid: 0}},
	}, &attrOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for chown Setattr, got %v", errno)
	}
	if errno := handles[0].Setattr(context.Background(), &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_SIZE, Size: 16},
	}, &attrOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for non-zero truncate Setattr, got %v", errno)
	}

	// Valid write + atomic single-Flush commit.
	reqBytes := mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "uname", Args: []string{"-a"}})
	if _, errno := b.writeSlot(handles[0], reqBytes, 0); errno != 0 {
		t.Fatalf("writeSlot failed: %v", errno)
	}
	if errno := handles[0].Setattr(context.Background(), &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_SIZE, Size: 0},
	}, &attrOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for truncate after write, got %v", errno)
	}
	if errno := b.flushSlot(handles[0]); errno != 0 {
		t.Fatalf("first flushSlot failed: %v", errno)
	}
	if errno := handles[0].Setattr(context.Background(), &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MODE, Mode: 0o600},
	}, &attrOut); errno != syscall.EROFS {
		t.Fatalf("expected EROFS for Setattr after flush, got %v", errno)
	}
	// Second Flush is a no-op. Subsequent Write returns EROFS.
	if errno := b.flushSlot(handles[0]); errno != 0 {
		t.Fatalf("second flushSlot should be idempotent, got %v", errno)
	}
	if _, errno := b.writeSlot(handles[0], []byte("x"), 0); errno != syscall.EROFS {
		t.Fatalf("expected EROFS on write after flush, got %v", errno)
	}

	// Wait for jittered no-broker denial to populate respBuf and assert StatusDenied.
	var gotResp []byte
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		if sl := b.slots[ids[0]]; sl != nil && sl.state == slotDone {
			gotResp = append([]byte(nil), sl.respBuf...)
		}
		b.mu.Unlock()
		if len(gotResp) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(gotResp) == 0 {
		t.Fatal("timed out waiting for jittered no-broker denial response")
	}
	var decoded remoteproto.ExecResponse
	if err := json.Unmarshal(gotResp, &decoded); err != nil || decoded.Status != remoteproto.StatusDenied || decoded.ExitCode != remoteproto.DenyExitCode {
		t.Fatalf("expected StatusDenied response, got %+v err=%v", decoded, err)
	}

	// Open resp handle via real respFileNode.Open, then unlink and verify ESTALE revocation.
	rNode := &respFileNode{b: b, id: ids[0]}
	rawFH, _, errno := rNode.Open(context.Background(), syscall.O_RDONLY)
	if errno != 0 {
		t.Fatalf("respFileNode.Open failed: %v", errno)
	}
	rh := rawFH.(*respFileHandle)

	if errno := b.unlinkSlot(ids[0]); errno != 0 {
		t.Fatalf("unlinkSlot failed: %v", errno)
	}
	if errno := handles[0].Setattr(context.Background(), &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MODE, Mode: 0o600},
	}, &attrOut); errno != syscall.ESTALE {
		t.Fatalf("expected ESTALE for revoked reqFileHandle.Setattr, got %v", errno)
	}
	if errno := (&reqFileNode{b: b, id: ids[0]}).Getattr(context.Background(), nil, &attrOut); errno != syscall.ESTALE {
		t.Fatalf("expected ESTALE for revoked reqFileNode.Getattr, got %v", errno)
	}
	buf := make([]byte, 64)
	if _, errno := rh.Read(context.Background(), buf, 0); errno != syscall.ESTALE {
		t.Fatalf("expected ESTALE after Unlink handle revocation, got %v", errno)
	}
	if rh.data != nil {
		t.Fatal("expected revoked resp handle buffer pointer to be nil for GC")
	}
	var doneAttr fuse.AttrOut
	if errno := (&doneFileNode{b: b, id: ids[0]}).Getattr(context.Background(), nil, &doneAttr); errno != syscall.ESTALE {
		t.Fatalf("expected ESTALE for revoked doneFileNode, got %v", errno)
	}

	// TTL reaper evicts unclosed drafts after DraftTTL.
	now = now.Add(31 * time.Second)
	b.ReapExpired(now)
	b.mu.Lock()
	remaining := len(b.slots)
	totalBytes := b.totalBytes
	b.mu.Unlock()
	if remaining != 0 || totalBytes != 0 {
		t.Fatalf("expected 0 remaining slots and 0 bytes after TTL reap, got slots=%d bytes=%d", remaining, totalBytes)
	}
}

func TestBridgeLiveFUSEAndBrokerAttach(t *testing.T) {
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("/dev/fuse unavailable")
	}
	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mntDir := filepath.Join(tmpDir, "remote")
	if err := os.Mkdir(mntDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmpDir, "remote.sock")
	staticELF := makeMinimalStaticELF(false)

	b, err := New(Options{
		MountDir:         mntDir,
		SockPath:         sockPath,
		GuestUID:         uint32(os.Geteuid()),
		GuestGID:         uint32(os.Getegid()),
		ClientReader:     bytes.NewReader(staticELF),
		ClientSize:       int64(len(staticELF)),
		RequireStaticELF: true,
		DenyJitterMin:    time.Millisecond,
		DenyJitterMax:    2 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if err := b.Mount(); err != nil {
		t.Skipf("FUSE mount unavailable in this environment: %v", err)
	}
	defer closeTestBridge(t, b)

	// Verify bin/agbox-remote and INSTRUCTIONS.md are readable.
	gotBin, err := os.ReadFile(filepath.Join(mntDir, "bin", GuestClientName))
	if err != nil || !bytes.Equal(gotBin, staticELF) {
		t.Fatalf("read bin/agbox-remote failed: err=%v len=%d", err, len(gotBin))
	}
	gotInstr, err := os.ReadFile(filepath.Join(mntDir, "INSTRUCTIONS.md"))
	if err != nil || !strings.Contains(string(gotInstr), "agbox-remote") {
		t.Fatalf("read INSTRUCTIONS.md failed: err=%v", err)
	}

	// Verify symlink/mkdir rejected in req/.
	if err := os.Symlink("/etc/passwd", filepath.Join(mntDir, "req", "00000000000000000000000000000099")); err == nil {
		t.Fatal("expected symlink in req/ to fail")
	}

	// Verify status before broker attach.
	st, err := QueryStatus(sockPath)
	if err != nil {
		t.Fatalf("QueryStatus failed: %v", err)
	}
	if st.Attached {
		t.Fatalf("expected Attached=false before broker connects, got %+v", st)
	}

	// Attach a mock broker and reject a second broker.
	conn, err := DialAttach(sockPath, "127.0.0.1:9999", "ops@remote", "/tmp/pol.json")
	if err != nil {
		t.Fatalf("DialAttach failed: %v", err)
	}
	defer closeTestConn(t, conn)

	if _, err := DialAttach(sockPath, "127.0.0.1:8888", "ops@remote", ""); err == nil {
		t.Fatal("expected second concurrent broker attach to fail")
	}

	st, err = QueryStatus(sockPath)
	if err != nil || !st.Attached || st.Peer != "127.0.0.1:9999" {
		t.Fatalf("unexpected attached status: %+v, err=%v", st, err)
	}

	// Handle one request over the live FUSE mount + remote.sock.
	brokerErrCh1 := make(chan error, 1)
	go func() {
		typ, payload, _, rErr := remoteproto.ReadFrame(conn, remoteproto.PostAuthMaxFrameBytes)
		if rErr != nil || typ != "bridge" {
			brokerErrCh1 <- fmt.Errorf("read frame 1: typ=%q err=%v", typ, rErr)
			return
		}
		var msg remoteproto.BridgeMessage
		if dErr := remoteproto.DecodeStrict(payload, &msg); dErr != nil || msg.Op != "req" {
			brokerErrCh1 <- fmt.Errorf("decode msg 1: op=%q err=%v", msg.Op, dErr)
			return
		}
		resp := remoteproto.ExecResponse{
			ReqID:     msg.SlotID,
			Status:    remoteproto.StatusCompleted,
			ExitCode:  0,
			StdoutB64: base64.StdEncoding.EncodeToString([]byte("hello-remote\n")),
		}
		_, wErr := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
			Op:       "resp",
			SlotID:   msg.SlotID,
			Response: &resp,
		}, remoteproto.PostAuthMaxFrameBytes)
		brokerErrCh1 <- wErr
	}()

	slotID := "abcdef0123456789abcdef0123456789"
	reqPath := filepath.Join(mntDir, "req", slotID)
	rawReq := mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "echo", Args: []string{"hi"}})
	f, err := os.OpenFile(reqPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("create req file failed: %v", err)
	}
	// Verify fchmod on the newly created req handle succeeds (matches msb PassthroughFs stat-virt=off).
	if err := f.Chmod(0o600); err != nil {
		closeIgnoreTestErr(f)
		t.Fatalf("fchmod on req file failed: %v", err)
	}
	fi, err := f.Stat()
	if err != nil {
		closeIgnoreTestErr(f)
		t.Fatalf("fstat on req file failed: %v", err)
	}
	if fi.Mode().Perm() != 0o200 {
		closeIgnoreTestErr(f)
		t.Fatalf("expected req file perm 0200 after fchmod, got %04o", fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		closeIgnoreTestErr(f)
		t.Fatalf("expected req file Nlink=1, got %+v", fi.Sys())
	}
	if err := f.Chmod(os.ModeSetuid | 0o600); !errors.Is(err, syscall.EPERM) {
		closeIgnoreTestErr(f)
		t.Fatalf("expected EPERM for setuid fchmod on req file, got %v", err)
	}
	if err := f.Truncate(16); !errors.Is(err, syscall.EPERM) {
		closeIgnoreTestErr(f)
		t.Fatalf("expected EPERM for non-zero ftruncate on req file, got %v", err)
	}
	if _, err := f.Write(rawReq); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(reqPath, 0o600); !errors.Is(err, syscall.EROFS) {
		t.Fatalf("expected EROFS for chmod after flush, got %v", err)
	}

	// Wait for slotID in done/.
	found := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		entries, err := os.ReadDir(filepath.Join(mntDir, "done"))
		if err != nil {
			t.Fatalf("readdir done failed: %v", err)
		}
		for _, e := range entries {
			if e.Name() == slotID {
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		t.Fatal("slot did not appear in done/")
	}

	rawResp, err := os.ReadFile(filepath.Join(mntDir, "resp", slotID))
	if err != nil {
		t.Fatalf("read resp failed: %v", err)
	}
	var got remoteproto.ExecResponse
	if err := json.Unmarshal(rawResp, &got); err != nil || got.Status != remoteproto.StatusCompleted {
		t.Fatalf("unexpected resp: %+v, err=%v", got, err)
	}
	if err := os.Remove(reqPath); err != nil {
		t.Fatalf("unlink req failed: %v", err)
	}
	if bErr := <-brokerErrCh1; bErr != nil {
		t.Fatalf("mock broker 1 failed: %v", bErr)
	}

	// Verify msb v0.7.0 PassthroughFs create sequence: openat(O_CREAT|O_EXCL|O_WRONLY),
	// close empty fd, lookup via O_PATH, reopen via /proc/self/fd, pwrite, dup+close flush.
	brokerErrCh2 := make(chan error, 1)
	go func() {
		typ, payload, _, rErr := remoteproto.ReadFrame(conn, remoteproto.PostAuthMaxFrameBytes)
		if rErr != nil || typ != "bridge" {
			brokerErrCh2 <- fmt.Errorf("read frame 2: typ=%q err=%v", typ, rErr)
			return
		}
		var msg remoteproto.BridgeMessage
		if dErr := remoteproto.DecodeStrict(payload, &msg); dErr != nil || msg.Op != "req" {
			brokerErrCh2 <- fmt.Errorf("decode msg 2: op=%q err=%v", msg.Op, dErr)
			return
		}
		resp := remoteproto.ExecResponse{
			ReqID:     msg.SlotID,
			Status:    remoteproto.StatusCompleted,
			ExitCode:  0,
			StdoutB64: base64.StdEncoding.EncodeToString([]byte("hello-reopen\n")),
		}
		_, wErr := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
			Op:       "resp",
			SlotID:   msg.SlotID,
			Response: &resp,
		}, remoteproto.PostAuthMaxFrameBytes)
		brokerErrCh2 <- wErr
	}()

	slot2 := "fedcba9876543210fedcba9876543210"
	reqDirFD, err := unix.Open(filepath.Join(mntDir, "req"), unix.O_PATH|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open req dir O_PATH failed: %v", err)
	}
	defer func() {
		// Ignore close error on test directory FD cleanup.
		_ = unix.Close(reqDirFD)
	}()

	createFD, err := unix.Openat(reqDirFD, slot2, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		t.Fatalf("openat O_CREAT failed: %v", err)
	}
	// Concurrent write-only reopen while initial fd is still open must fail with EPERM.
	if dupOpen, err := unix.Openat(reqDirFD, slot2, unix.O_WRONLY|unix.O_CLOEXEC, 0); err == nil {
		closeTestFD(dupOpen)
		closeTestFD(createFD)
		t.Fatal("expected EPERM for concurrent O_WRONLY open before initial close")
	} else if !errors.Is(err, syscall.EPERM) {
		closeTestFD(createFD)
		t.Fatalf("expected EPERM for concurrent O_WRONLY open, got %v", err)
	}
	if err := unix.Close(createFD); err != nil {
		t.Fatalf("close empty O_CREAT fd failed: %v", err)
	}

	pathFD, err := unix.Openat(reqDirFD, slot2, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("openat O_PATH after empty close failed: %v", err)
	}
	defer func() {
		// Ignore close error on test O_PATH FD cleanup.
		_ = unix.Close(pathFD)
	}()

	procPath := fmt.Sprintf("/proc/self/fd/%d", pathFD)
	// Read-only reopen of a closed empty draft must still fail with EPERM.
	if roFD, err := unix.Open(procPath, unix.O_RDONLY|unix.O_CLOEXEC, 0); err == nil {
		closeTestFD(roFD)
		t.Fatal("expected EPERM for O_RDONLY reopen of draft slot")
	} else if !errors.Is(err, syscall.EPERM) {
		t.Fatalf("expected EPERM for O_RDONLY reopen, got %v", err)
	}

	reopenFD, err := unix.Open(procPath, unix.O_WRONLY|unix.O_EXCL|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("reopen empty draft via /proc/self/fd failed: %v", err)
	}
	// Second write-only reopen must fail with EPERM.
	if secondFD, err := unix.Open(procPath, unix.O_WRONLY|unix.O_CLOEXEC, 0); err == nil {
		closeTestFD(secondFD)
		closeTestFD(reopenFD)
		t.Fatal("expected EPERM for second reopen of draft slot")
	} else if !errors.Is(err, syscall.EPERM) {
		closeTestFD(reopenFD)
		t.Fatalf("expected EPERM for second reopen, got %v", err)
	}

	if n, err := unix.Pwrite(reopenFD, rawReq, 0); err != nil || n != len(rawReq) {
		closeTestFD(reopenFD)
		t.Fatalf("pwrite on reopened draft failed: n=%d err=%v", n, err)
	}
	// Simulate PassthroughFs::do_flush (dup + close) followed by release (close).
	dupFD, err := unix.Dup(reopenFD)
	if err != nil {
		closeTestFD(reopenFD)
		t.Fatalf("dup reopened fd failed: %v", err)
	}
	if err := unix.Close(dupFD); err != nil {
		closeTestFD(reopenFD)
		t.Fatalf("close dup fd (flush) failed: %v", err)
	}
	if err := unix.Close(reopenFD); err != nil {
		t.Fatalf("close reopened fd (release) failed: %v", err)
	}
	// Post-flush reopen must fail with EPERM.
	if postFD, err := unix.Open(procPath, unix.O_WRONLY|unix.O_CLOEXEC, 0); err == nil {
		closeTestFD(postFD)
		t.Fatal("expected EPERM for reopen after flush")
	} else if !errors.Is(err, syscall.EPERM) {
		t.Fatalf("expected EPERM for reopen after flush, got %v", err)
	}

	found2 := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		entries, err := os.ReadDir(filepath.Join(mntDir, "done"))
		if err != nil {
			t.Fatalf("readdir done (reopen) failed: %v", err)
		}
		for _, e := range entries {
			if e.Name() == slot2 {
				found2 = true
				break
			}
		}
		if found2 {
			break
		}
	}
	if !found2 {
		t.Fatal("reopened slot did not appear in done/")
	}
	rawResp2, err := os.ReadFile(filepath.Join(mntDir, "resp", slot2))
	if err != nil {
		t.Fatalf("read resp (reopen) failed: %v", err)
	}
	var got2 remoteproto.ExecResponse
	if err := json.Unmarshal(rawResp2, &got2); err != nil || got2.Status != remoteproto.StatusCompleted {
		t.Fatalf("unexpected reopened resp: %+v, err=%v", got2, err)
	}
	if err := os.Remove(filepath.Join(mntDir, "req", slot2)); err != nil {
		t.Fatalf("unlink reopened req failed: %v", err)
	}
	if bErr := <-brokerErrCh2; bErr != nil {
		t.Fatalf("mock broker 2 failed: %v", bErr)
	}
}

func TestBridgeRateLimitMemoryCapDoneTTLAndMonotonicMtime(t *testing.T) {
	staticELF := makeMinimalStaticELF(false)
	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmpDir, "remote.sock")
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	b, err := New(Options{
		SockPath:         sockPath,
		ClientReader:     bytes.NewReader(staticELF),
		ClientSize:       int64(len(staticELF)),
		RequireStaticELF: true,
		DenyJitterMin:    time.Millisecond,
		DenyJitterMax:    2 * time.Millisecond,
		DraftTTL:         30 * time.Second,
		DoneTTL:          60 * time.Second,
		RatePerSec:       1,
		RateBurst:        2,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.startControlSocket(); err != nil {
		t.Fatal(err)
	}
	defer closeTestBridge(t, b)

	// Rate limiter allows burst of 2, rejects 3rd with EAGAIN, then refills after advancing Now.
	id1 := "10000000000000000000000000000001"
	id2 := "10000000000000000000000000000002"
	id3 := "10000000000000000000000000000003"
	if _, _, errno := b.createSlot(id1); errno != 0 {
		t.Fatalf("slot 1 failed: %v", errno)
	}
	if _, _, errno := b.createSlot(id2); errno != 0 {
		t.Fatalf("slot 2 failed: %v", errno)
	}
	if _, _, errno := b.createSlot(id3); errno != syscall.EAGAIN {
		t.Fatalf("expected rate-limit EAGAIN on slot 3, got %v", errno)
	}
	now = now.Add(2 * time.Second)
	_, fh3, errno := b.createSlot(id3)
	if errno != 0 {
		t.Fatalf("expected refilled rate token for slot 3, got %v", errno)
	}

	// Enforce 16 MiB MaxTotalBytes cap on writeSlot and CompleteSlot fallback.
	b.mu.Lock()
	b.totalBytes = MaxTotalBytes - 4
	b.mu.Unlock()
	if _, errno := b.writeSlot(fh3, []byte("12345"), 0); errno != syscall.ENOSPC {
		t.Fatalf("expected ENOSPC when exceeding MaxTotalBytes, got %v", errno)
	}
	b.mu.Lock()
	b.totalBytes = 0
	b.mu.Unlock()

	// Bad JSON and oversized base64 stdin in flushSlot both resolve to StatusDenied.
	_, fhBad, errno := b.createSlot("10000000000000000000000000000004")
	if errno != 0 {
		t.Fatal(errno)
	}
	if _, errno := b.writeSlot(fhBad, []byte("{bad-json"), 0); errno != 0 {
		t.Fatal(errno)
	}
	if errno := b.flushSlot(fhBad); errno != 0 {
		t.Fatal(errno)
	}
	waitSlotDone := func(id string) remoteproto.ExecResponse {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			b.mu.Lock()
			sl := b.slots[id]
			var raw []byte
			if sl != nil && sl.state == slotDone {
				raw = append([]byte(nil), sl.respBuf...)
			}
			b.mu.Unlock()
			if len(raw) > 0 {
				var r remoteproto.ExecResponse
				if err := json.Unmarshal(raw, &r); err != nil {
					t.Fatalf("unmarshal slot %s resp: %v", id, err)
				}
				return r
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for slot %s completion", id)
		return remoteproto.ExecResponse{}
	}
	if r := waitSlotDone("10000000000000000000000000000004"); r.Status != remoteproto.StatusDenied {
		t.Fatalf("expected StatusDenied for bad JSON request, got %+v", r)
	}
	if errno := b.unlinkSlot("10000000000000000000000000000004"); errno != 0 {
		t.Fatalf("unlink bad JSON slot: %v", errno)
	}

	// Oversized base64 stdin (> MaxStdinBytes) resolves to StatusDenied.
	now = now.Add(2 * time.Second)
	oversizeStdin := base64.StdEncoding.EncodeToString(make([]byte, remoteproto.MaxStdinBytes+1))
	overReq := mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "cat", StdinB64: oversizeStdin})
	if _, errno := b.writeSlot(fh3, overReq, 0); errno != 0 {
		t.Fatalf("writeSlot oversized stdin json failed: %v", errno)
	}
	if errno := b.flushSlot(fh3); errno != 0 {
		t.Fatal(errno)
	}
	if r := waitSlotDone(id3); r.Status != remoteproto.StatusDenied {
		t.Fatalf("expected StatusDenied for oversized stdin, got %+v", r)
	}

	// CompleteSlot falls back to DeniedResponse when resp would exceed MaxTotalBytes,
	// and bumps doneMtime/respMtime monotonically even when Now does not advance.
	if errno := b.unlinkSlot(id1); errno != 0 {
		t.Fatalf("unlink id1: %v", errno)
	}
	if errno := b.unlinkSlot(id2); errno != 0 {
		t.Fatalf("unlink id2: %v", errno)
	}
	if errno := b.unlinkSlot(id3); errno != 0 {
		t.Fatalf("unlink id3: %v", errno)
	}
	// Attach a mock broker so flushing slotCap transitions it naturally into slotPending.
	brokerConn, err := DialAttach(sockPath, "127.0.0.1:7777", "ops@cap", "")
	if err != nil {
		t.Fatalf("DialAttach for cap test: %v", err)
	}
	defer closeTestConn(t, brokerConn)
	now = now.Add(2 * time.Second)
	slotCap := "10000000000000000000000000000005"
	_, fhCap, errno := b.createSlot(slotCap)
	if errno != 0 {
		t.Fatalf("createSlot(slotCap): %v", errno)
	}
	validCapReq := mustMarshal(t, remoteproto.GuestRequest{Version: remoteproto.ProtocolVersion, Executable: "echo"})
	if _, errno := b.writeSlot(fhCap, validCapReq, 0); errno != 0 {
		t.Fatalf("writeSlot(slotCap): %v", errno)
	}
	if errno := b.flushSlot(fhCap); errno != 0 {
		t.Fatalf("flushSlot(slotCap): %v", errno)
	}
	b.mu.Lock()
	mtBefore := b.doneMtime
	b.totalBytes = MaxTotalBytes - 10
	b.mu.Unlock()
	b.CompleteSlot(slotCap, remoteproto.ExecResponse{
		ReqID:     slotCap,
		Status:    remoteproto.StatusCompleted,
		StdoutB64: base64.StdEncoding.EncodeToString(make([]byte, 512)),
	})
	b.mu.Lock()
	mtAfter := b.doneMtime
	rawFallback := append([]byte(nil), b.slots[slotCap].respBuf...)
	b.totalBytes = int64(len(rawFallback))
	b.mu.Unlock()
	if !mtAfter.After(mtBefore) {
		t.Fatalf("expected monotonic mtime bump without clock advance: before=%v after=%v", mtBefore, mtAfter)
	}
	var fbResp remoteproto.ExecResponse
	if err := json.Unmarshal(rawFallback, &fbResp); err != nil || fbResp.Status != remoteproto.StatusDenied {
		t.Fatalf("expected CompleteSlot memory cap fallback to StatusDenied, got %+v err=%v", fbResp, err)
	}

	// DoneTTL eviction revokes open respFileHandle with ESTALE and releases buffer memory.
	rNode := &respFileNode{b: b, id: slotCap}
	rawFH, _, errno := rNode.Open(context.Background(), syscall.O_RDONLY)
	if errno != 0 {
		t.Fatalf("respFileNode.Open failed: %v", errno)
	}
	rh := rawFH.(*respFileHandle)
	now = now.Add(61 * time.Second)
	b.ReapExpired(now)
	if _, errno := rh.Read(context.Background(), make([]byte, 16), 0); errno != syscall.ESTALE {
		t.Fatalf("expected ESTALE after DoneTTL eviction, got %v", errno)
	}
	if rh.data != nil {
		t.Fatal("expected DoneTTL eviction to nil respFileHandle.data")
	}
}

func TestBridgeControlSocketNoFUSEAndDirectNodeErrors(t *testing.T) {
	staticELF := makeMinimalStaticELF(false)
	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmpDir, "remote.sock")

	b, err := New(Options{
		SockPath:         sockPath,
		ClientReader:     bytes.NewReader(staticELF),
		ClientSize:       int64(len(staticELF)),
		RequireStaticELF: true,
		DenyJitterMin:    time.Millisecond,
		DenyJitterMax:    2 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.startControlSocket(); err != nil {
		t.Fatalf("startControlSocket failed: %v", err)
	}
	defer closeTestBridge(t, b)

	// Verify QueryStatus before attach.
	st, err := QueryStatus(sockPath)
	if err != nil || st.Attached || st.Pending != 0 {
		t.Fatalf("unexpected initial QueryStatus: %+v err=%v", st, err)
	}

	// Attach broker 1 and reject broker 2.
	conn, err := DialAttach(sockPath, "127.0.0.1:4444", "ops@host", "/tmp/pol.json")
	if err != nil {
		t.Fatalf("DialAttach failed: %v", err)
	}
	if _, err := DialAttach(sockPath, "127.0.0.1:5555", "ops@host", ""); err == nil {
		t.Fatal("expected second broker attach rejection")
	}

	// Verify strict req-before-cancel ordering on flush followed immediately by unlink.
	slotA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	_, fhA, errno := b.createSlot(slotA)
	if errno != 0 {
		t.Fatal(errno)
	}
	rawReq := mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "sleep", Args: []string{"10"}})
	if _, errno := b.writeSlot(fhA, rawReq, 0); errno != 0 {
		t.Fatal(errno)
	}
	if errno := b.flushSlot(fhA); errno != 0 {
		t.Fatal(errno)
	}
	if errno := b.unlinkSlot(slotA); errno != 0 {
		t.Fatal(errno)
	}

	readBrokerMsg := func() remoteproto.BridgeMessage {
		t.Helper()
		if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		typ, payload, _, err := remoteproto.ReadFrame(conn, remoteproto.PostAuthMaxFrameBytes)
		if err != nil || typ != "bridge" {
			t.Fatalf("ReadFrame failed: typ=%q err=%v", typ, err)
		}
		var m remoteproto.BridgeMessage
		if err := remoteproto.DecodeStrict(payload, &m); err != nil {
			t.Fatalf("DecodeStrict failed: %v", err)
		}
		return m
	}
	msg1 := readBrokerMsg()
	msg2 := readBrokerMsg()
	if msg1.Op != "req" || msg1.SlotID != slotA || msg2.Op != "cancel" || msg2.SlotID != slotA {
		t.Fatalf("expected strict req then cancel order, got msg1=%+v msg2=%+v", msg1, msg2)
	}

	// Disconnecting the broker immediately denies pending slots via denyAllPendingLocked.
	slotB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	_, fhB, errno := b.createSlot(slotB)
	if errno != 0 {
		t.Fatal(errno)
	}
	if _, errno := b.writeSlot(fhB, rawReq, 0); errno != 0 {
		t.Fatal(errno)
	}
	if errno := b.flushSlot(fhB); errno != 0 {
		t.Fatal(errno)
	}
	msg3 := readBrokerMsg()
	if msg3.Op != "req" || msg3.SlotID != slotB {
		t.Fatalf("expected req for slotB, got %+v", msg3)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close broker conn: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var deniedOnDrop bool
	for time.Now().Before(deadline) {
		b.mu.Lock()
		if sl := b.slots[slotB]; sl != nil && sl.state == slotDone {
			var r remoteproto.ExecResponse
			if json.Unmarshal(sl.respBuf, &r) == nil && r.Status == remoteproto.StatusDenied {
				deniedOnDrop = true
			}
		}
		b.mu.Unlock()
		if deniedOnDrop {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !deniedOnDrop {
		t.Fatal("expected pending slot to resolve to StatusDenied when broker disconnects")
	}

	// VerifyUnixSocketOwner rejection paths with exact error substrings.
	if err := VerifyUnixSocketOwner(sockPath, nil, -1); err == nil || !strings.Contains(err.Error(), "invalid expected UID") {
		t.Fatalf("expected invalid UID error, got %v", err)
	}
	if err := VerifyUnixSocketOwner(filepath.Join(tmpDir, "missing.sock"), nil, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "stat socket") {
		t.Fatalf("expected stat socket error for missing path, got %v", err)
	}
	regFile := filepath.Join(tmpDir, "regular")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyUnixSocketOwner(regFile, nil, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "refusing non-socket path") {
		t.Fatalf("expected non-socket error for regular file, got %v", err)
	}
	if err := VerifyUnixSocketOwner(filepath.Join(regFile, "child.sock"), nil, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "refusing non-directory socket parent") {
		t.Fatalf("expected non-directory parent error, got %v", err)
	}
	symSock := filepath.Join(tmpDir, "sym.sock")
	if err := os.Symlink(sockPath, symSock); err != nil {
		t.Fatal(err)
	}
	if err := VerifyUnixSocketOwner(symSock, nil, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "refusing non-socket path") {
		t.Fatalf("expected non-socket error for symlinked socket, got %v", err)
	}
	wideDir := filepath.Join(tmpDir, "wide")
	if err := os.Mkdir(wideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wideSock := filepath.Join(wideDir, "x.sock")
	wideLn, err := net.Listen("unix", wideSock)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestConn(t, wideLn)
	if err := os.Chmod(wideSock, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyUnixSocketOwner(wideSock, nil, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "insecure socket dir permissions") {
		t.Fatalf("expected insecure socket dir permissions error, got %v", err)
	}
	// Real socket in 0700 dir with world-writable 0666 mode fails socket perm check.
	permSockDir := filepath.Join(tmpDir, "perm0700")
	if err := os.Mkdir(permSockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permSockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	permSock := filepath.Join(permSockDir, "wide.sock")
	permLn, err := net.Listen("unix", permSock)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestConn(t, permLn)
	if err := os.Chmod(permSock, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := VerifyUnixSocketOwner(permSock, nil, os.Geteuid()); err == nil || !strings.Contains(err.Error(), "insecure socket permissions") {
		t.Fatalf("expected insecure socket permissions error, got %v", err)
	}
	if err := VerifyUnixSocketOwner(sockPath, nil, os.Geteuid()+1); err == nil || !strings.Contains(err.Error(), "owner UID does not match") {
		t.Fatalf("expected socket dir owner UID mismatch error, got %v", err)
	}
	conn2, err := DialAttach(sockPath, "127.0.0.1:6666", "ops@host", "")
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestConn(t, conn2)
	if err := VerifyUnixSocketOwner("", conn2, os.Geteuid()+1); err == nil || !strings.Contains(err.Error(), "peer UID") {
		t.Fatalf("expected SO_PEERCRED peer UID mismatch error, got %v", err)
	}

	// Direct node EPERM and EROFS checks.
	reqDir := &reqDirNode{b: b}
	var eOut fuse.EntryOut
	if _, _, _, errno := reqDir.Create(context.Background(), slotA, syscall.O_RDWR, 0o200, &eOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for O_RDWR Create, got %v", errno)
	}
	if _, _, _, errno := reqDir.Create(context.Background(), slotA, syscall.O_WRONLY|syscall.O_APPEND, 0o200, &eOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for O_APPEND Create, got %v", errno)
	}
	if _, errno := reqDir.Mkdir(context.Background(), "x", 0o700, &eOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for Mkdir, got %v", errno)
	}
	if _, errno := reqDir.Symlink(context.Background(), "a", "b", &eOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for Symlink, got %v", errno)
	}
	if _, errno := reqDir.Mknod(context.Background(), "x", 0o600, 0, &eOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for Mknod, got %v", errno)
	}
	if _, errno := reqDir.Link(context.Background(), reqDir, "x", &eOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for Link, got %v", errno)
	}
	if errno := reqDir.Rename(context.Background(), "a", reqDir, "b", 0); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for Rename, got %v", errno)
	}
	if _, _, errno := (&reqFileNode{b: b, id: slotB}).Open(context.Background(), syscall.O_RDONLY); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for reqFileNode.Open O_RDONLY, got %v", errno)
	}
	if _, _, errno := (&reqFileNode{b: b, id: slotB}).Open(context.Background(), syscall.O_WRONLY); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for reqFileNode.Open on completed slot, got %v", errno)
	}
	// Direct unit check for empty-close + single O_WRONLY reopen + second-reopen rejection.
	slotC := "cccccccccccccccccccccccccccccccc"
	_, fhC, errno := b.createSlot(slotC)
	if errno != 0 {
		t.Fatalf("createSlot(slotC): %v", errno)
	}
	if _, _, errno := (&reqFileNode{b: b, id: slotC}).Open(context.Background(), syscall.O_WRONLY); errno != syscall.EPERM {
		t.Fatalf("expected EPERM before empty close, got %v", errno)
	}
	if errno := b.flushSlot(fhC); errno != 0 {
		t.Fatalf("empty flushSlot(fhC): %v", errno)
	}
	if errno := b.flushSlot(fhC); errno != 0 {
		t.Fatalf("second empty flushSlot(fhC) should be idempotent, got %v", errno)
	}
	if _, _, errno := (&reqFileNode{b: b, id: slotC}).Open(context.Background(), syscall.O_WRONLY|syscall.O_APPEND); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for O_APPEND reopen, got %v", errno)
	}
	rawFHC2, _, errno := (&reqFileNode{b: b, id: slotC}).Open(context.Background(), syscall.O_WRONLY)
	if errno != 0 {
		t.Fatalf("single O_WRONLY reopen of empty draft failed: %v", errno)
	}
	fhC2 := rawFHC2.(*reqFileHandle)
	if _, _, errno := (&reqFileNode{b: b, id: slotC}).Open(context.Background(), syscall.O_WRONLY); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for second reopen, got %v", errno)
	}
	// Closing the reopened handle with 0 bytes commits and denies instead of staying draft.
	if errno := b.flushSlot(fhC2); errno != 0 {
		t.Fatalf("empty flushSlot(fhC2): %v", errno)
	}
	b.mu.Lock()
	cState := b.slots[slotC].state
	b.mu.Unlock()
	if cState != slotPending && cState != slotDone {
		t.Fatalf("expected reopened empty flush to commit slotC, got state=%v", cState)
	}
	if errno := b.unlinkSlot(slotC); errno != 0 {
		t.Fatalf("unlink slotC: %v", errno)
	}
	if _, _, errno := (&staticFileNode{b: b, rdr: bytes.NewReader(nil), mode: 0o444}).Open(context.Background(), syscall.O_WRONLY); errno != syscall.EROFS {
		t.Fatalf("expected EROFS for writable staticFileNode.Open, got %v", errno)
	}
	if _, _, errno := (&respFileNode{b: b, id: slotB}).Open(context.Background(), syscall.O_WRONLY); errno != syscall.EROFS {
		t.Fatalf("expected EROFS for writable respFileNode.Open, got %v", errno)
	}
	if _, _, errno := (&doneFileNode{b: b, id: slotB}).Open(context.Background(), syscall.O_WRONLY); errno != syscall.EROFS {
		t.Fatalf("expected EROFS for writable doneFileNode.Open, got %v", errno)
	}
}

type failingReaderAt struct{}

func (failingReaderAt) ReadAt([]byte, int64) (int, error) {
	return 0, errors.New("synthetic read error")
}

func collectDirEntries(t *testing.T, ds fs.DirStream) map[string]fuse.DirEntry {
	t.Helper()
	out := make(map[string]fuse.DirEntry)
	for ds.HasNext() {
		entry, errno := ds.Next()
		if errno != 0 {
			t.Fatalf("DirStream.Next failed: %v", errno)
		}
		out[entry.Name] = entry
	}
	ds.Close()
	return out
}

func readFuseResult(t *testing.T, res fuse.ReadResult, size int) []byte {
	t.Helper()
	buf := make([]byte, size)
	got, st := res.Bytes(buf)
	if st != fuse.OK {
		t.Fatalf("ReadResult.Bytes failed: %v", st)
	}
	return append([]byte(nil), got...)
}

func TestBridgeDirectFUSENodesWithoutDevFuse(t *testing.T) {
	staticELF := makeMinimalStaticELF(false)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmpDir, "remote.sock")
	b, err := New(Options{
		SockPath:         sockPath,
		ClientReader:     bytes.NewReader(staticELF),
		ClientSize:       int64(len(staticELF)),
		RequireStaticELF: true,
		DenyJitterMin:    time.Millisecond,
		DenyJitterMax:    2 * time.Millisecond,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.startControlSocket(); err != nil {
		t.Fatal(err)
	}
	defer closeTestBridge(t, b)

	// Attach a broker so flushSlot moves slots into slotPending deterministically.
	brokerConn, err := DialAttach(sockPath, "127.0.0.1:9001", "ops@direct", "/tmp/p.json")
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestConn(t, brokerConn)

	ctx := context.Background()
	root := &bridgeRootNode{b: b}
	// NewNodeFS initializes the embedded inode on root for direct node calls.
	_ = fs.NewNodeFS(root, nil)

	// bridgeRootNode Getattr, Readdir, Lookup.
	var attr fuse.AttrOut
	if errno := root.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFDIR|0o555 || attr.Nlink != 6 {
		t.Fatalf("unexpected root Getattr: errno=%v attr=%+v", errno, attr)
	}
	rootEntries := collectDirEntries(t, func() fs.DirStream {
		ds, errno := root.Readdir(ctx)
		if errno != 0 {
			t.Fatalf("root.Readdir: %v", errno)
		}
		return ds
	}())
	for _, want := range []string{"bin", "INSTRUCTIONS.md", "req", "done", "resp", "stream"} {
		if _, ok := rootEntries[want]; !ok {
			t.Fatalf("missing root entry %q in %+v", want, rootEntries)
		}
	}
	var eOut fuse.EntryOut
	if _, errno := root.Lookup(ctx, "no-such-child", &eOut); errno != syscall.ENOENT {
		t.Fatalf("expected ENOENT for unknown root child, got %v", errno)
	}

	binInode, errno := root.Lookup(ctx, "bin", &eOut)
	if errno != 0 || binInode == nil {
		t.Fatalf("root.Lookup(bin): %v", errno)
	}
	instrInode, errno := root.Lookup(ctx, "INSTRUCTIONS.md", &eOut)
	if errno != 0 || instrInode == nil || eOut.Size != uint64(len(InstructionsMarkdown)) {
		t.Fatalf("root.Lookup(INSTRUCTIONS.md): errno=%v size=%d", errno, eOut.Size)
	}
	reqInode, errno := root.Lookup(ctx, "req", &eOut)
	if errno != 0 || reqInode == nil {
		t.Fatalf("root.Lookup(req): %v", errno)
	}
	doneInode, errno := root.Lookup(ctx, "done", &eOut)
	if errno != 0 || doneInode == nil {
		t.Fatalf("root.Lookup(done): %v", errno)
	}
	respInode, errno := root.Lookup(ctx, "resp", &eOut)
	if errno != 0 || respInode == nil {
		t.Fatalf("root.Lookup(resp): %v", errno)
	}

	// binDirNode Getattr, Readdir, Lookup.
	binDir := binInode.Operations().(*binDirNode)
	if errno := binDir.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFDIR|0o555 {
		t.Fatalf("binDir.Getattr: errno=%v mode=%o", errno, attr.Mode)
	}
	binDS, errno := binDir.Readdir(ctx)
	if errno != 0 {
		t.Fatalf("binDir.Readdir: %v", errno)
	}
	binEntries := collectDirEntries(t, binDS)
	if _, ok := binEntries[GuestClientName]; !ok {
		t.Fatalf("missing %s in bin/", GuestClientName)
	}
	if _, errno := binDir.Lookup(ctx, "other", &eOut); errno != syscall.ENOENT {
		t.Fatalf("expected ENOENT for unknown bin entry, got %v", errno)
	}
	clientInode, errno := binDir.Lookup(ctx, GuestClientName, &eOut)
	if errno != 0 || clientInode == nil || eOut.Size != uint64(len(staticELF)) {
		t.Fatalf("binDir.Lookup(client): errno=%v size=%d", errno, eOut.Size)
	}

	// staticFileNode and staticFileHandle: Getattr, Open, Read happy/partial/EOF/EIO.
	clientNode := clientInode.Operations().(*staticFileNode)
	if errno := clientNode.Getattr(ctx, nil, &attr); errno != 0 || attr.Size != uint64(len(staticELF)) {
		t.Fatalf("clientNode.Getattr: errno=%v size=%d", errno, attr.Size)
	}
	rawStaticFH, openFlags, errno := clientNode.Open(ctx, syscall.O_RDONLY)
	if errno != 0 || openFlags != fuse.FOPEN_KEEP_CACHE {
		t.Fatalf("clientNode.Open: errno=%v flags=%d", errno, openFlags)
	}
	staticFH := rawStaticFH.(*staticFileHandle)
	res, errno := staticFH.Read(ctx, make([]byte, 16), 0)
	if errno != 0 || !bytes.Equal(readFuseResult(t, res, 16), staticELF[:16]) {
		t.Fatalf("staticFH partial Read failed: errno=%v", errno)
	}
	res, errno = staticFH.Read(ctx, make([]byte, 32), int64(len(staticELF)))
	if errno != 0 || len(readFuseResult(t, res, 32)) != 0 {
		t.Fatalf("staticFH EOF Read failed: errno=%v", errno)
	}
	res, errno = staticFH.Read(ctx, make([]byte, 32), -1)
	if errno != 0 || len(readFuseResult(t, res, 32)) != 0 {
		t.Fatalf("staticFH negative offset Read failed: errno=%v", errno)
	}
	errStaticFH := &staticFileHandle{rdr: failingReaderAt{}, size: 16}
	if _, errno := errStaticFH.Read(ctx, make([]byte, 8), 0); errno != syscall.EIO {
		t.Fatalf("expected EIO from failing static reader, got %v", errno)
	}

	// INSTRUCTIONS.md node reads full markdown.
	instrNode := instrInode.Operations().(*staticFileNode)
	rawInstrFH, _, errno := instrNode.Open(ctx, syscall.O_RDONLY)
	if errno != 0 {
		t.Fatalf("instrNode.Open: %v", errno)
	}
	instrRes, errno := rawInstrFH.(*staticFileHandle).Read(ctx, make([]byte, len(InstructionsMarkdown)+16), 0)
	if errno != 0 || string(readFuseResult(t, instrRes, len(InstructionsMarkdown)+16)) != InstructionsMarkdown {
		t.Fatalf("INSTRUCTIONS.md content mismatch: errno=%v", errno)
	}

	// reqDirNode: Getattr, Lookup missing, Create, Readdir, Lookup active, Unlink missing.
	reqDir := reqInode.Operations().(*reqDirNode)
	if errno := reqDir.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFDIR|0o700 {
		t.Fatalf("reqDir.Getattr: errno=%v mode=%o", errno, attr.Mode)
	}
	if _, errno := reqDir.Lookup(ctx, "missing", &eOut); errno != syscall.ENOENT {
		t.Fatalf("expected ENOENT for missing req slot, got %v", errno)
	}
	if errno := reqDir.Unlink(ctx, "bad-id"); errno != syscall.ENOENT {
		t.Fatalf("expected ENOENT for invalid unlink name, got %v", errno)
	}

	slotID := "0123456789abcdef0123456789abcdef"
	reqFileInode, rawReqFH, reqOpenFlags, errno := reqDir.Create(ctx, slotID, syscall.O_WRONLY, 0o600, &eOut)
	if errno != 0 || reqFileInode == nil || reqOpenFlags != fuse.FOPEN_DIRECT_IO {
		t.Fatalf("reqDir.Create failed: errno=%v flags=%d", errno, reqOpenFlags)
	}
	reqFH := rawReqFH.(*reqFileHandle)
	reqFile := reqFileInode.Operations().(*reqFileNode)

	reqDS, errno := reqDir.Readdir(ctx)
	if errno != 0 {
		t.Fatalf("reqDir.Readdir: %v", errno)
	}
	if _, ok := collectDirEntries(t, reqDS)[slotID]; !ok {
		t.Fatalf("expected %s in reqDir.Readdir", slotID)
	}
	if _, errno := reqDir.Lookup(ctx, slotID, &eOut); errno != 0 {
		t.Fatalf("reqDir.Lookup(active): %v", errno)
	}

	// reqFileNode.Setattr with wrong FileHandle type returns EPERM, valid handle succeeds.
	if errno := reqFile.Setattr(ctx, staticFH, &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MODE, Mode: 0o600},
	}, &attr); errno != syscall.EPERM {
		t.Fatalf("expected EPERM for wrong fh type in reqFile.Setattr, got %v", errno)
	}
	if errno := reqFile.Setattr(ctx, reqFH, &fuse.SetAttrIn{
		SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MODE, Mode: 0o600},
	}, &attr); errno != 0 {
		t.Fatalf("reqFile.Setattr(valid fh): %v", errno)
	}

	// Empty Flush + Release + reopen-once via reqFileNode.Open + Write + Flush + Release.
	if errno := reqFH.Flush(ctx); errno != 0 {
		t.Fatalf("empty reqFH.Flush: %v", errno)
	}
	if errno := reqFH.Release(ctx); errno != 0 {
		t.Fatalf("reqFH.Release: %v", errno)
	}
	rawReopenedFH, _, errno := reqFile.Open(ctx, syscall.O_WRONLY)
	if errno != 0 {
		t.Fatalf("reqFile.Open(reopen): %v", errno)
	}
	reopenedFH := rawReopenedFH.(*reqFileHandle)
	reqPayload := mustMarshal(t, remoteproto.GuestRequest{
		Version:    remoteproto.ProtocolVersion,
		Executable: "uname",
		Args:       []string{"-a"},
	})
	written, errno := reopenedFH.Write(ctx, reqPayload, 0)
	if errno != 0 || int(written) != len(reqPayload) {
		t.Fatalf("reopenedFH.Write: n=%d errno=%v", written, errno)
	}
	if errno := reqFile.Getattr(ctx, nil, &attr); errno != 0 || attr.Size != uint64(len(reqPayload)) {
		t.Fatalf("reqFile.Getattr after write: errno=%v size=%d", errno, attr.Size)
	}
	if errno := reopenedFH.Flush(ctx); errno != 0 {
		t.Fatalf("reopenedFH.Flush: %v", errno)
	}
	if errno := reopenedFH.Release(ctx); errno != 0 {
		t.Fatalf("reopenedFH.Release: %v", errno)
	}

	// While slot is pending: done/ and resp/ lookup return ENOENT, doneFileNode.Open returns ESTALE.
	doneDir := doneInode.Operations().(*doneDirNode)
	respDir := respInode.Operations().(*respDirNode)
	if errno := doneDir.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFDIR|0o500 {
		t.Fatalf("doneDir.Getattr: errno=%v", errno)
	}
	if errno := respDir.Getattr(ctx, nil, &attr); errno != 0 || attr.Mode != fuse.S_IFDIR|0o500 {
		t.Fatalf("respDir.Getattr: errno=%v", errno)
	}
	if _, errno := doneDir.Lookup(ctx, slotID, &eOut); errno != syscall.ENOENT {
		t.Fatalf("expected ENOENT in doneDir while pending, got %v", errno)
	}
	if _, errno := respDir.Lookup(ctx, slotID, &eOut); errno != syscall.ENOENT {
		t.Fatalf("expected ENOENT in respDir while pending, got %v", errno)
	}
	if _, _, errno := (&doneFileNode{b: b, id: slotID}).Open(ctx, syscall.O_RDONLY); errno != syscall.ESTALE {
		t.Fatalf("expected ESTALE for doneFileNode.Open while pending, got %v", errno)
	}

	// Complete the slot and exercise doneDir/doneFile and respDir/respFile/respHandle.
	respPayload := remoteproto.ExecResponse{
		ReqID:     slotID,
		Status:    remoteproto.StatusCompleted,
		ExitCode:  0,
		StdoutB64: base64.StdEncoding.EncodeToString([]byte("direct-fuse-ok\n")),
	}
	b.CompleteSlot(slotID, respPayload)

	doneDS, errno := doneDir.Readdir(ctx)
	if errno != 0 {
		t.Fatalf("doneDir.Readdir: %v", errno)
	}
	if _, ok := collectDirEntries(t, doneDS)[slotID]; !ok {
		t.Fatalf("expected %s in doneDir.Readdir", slotID)
	}
	doneFileInode, errno := doneDir.Lookup(ctx, slotID, &eOut)
	if errno != 0 || doneFileInode == nil {
		t.Fatalf("doneDir.Lookup(done): %v", errno)
	}
	doneFile := doneFileInode.Operations().(*doneFileNode)
	if errno := doneFile.Getattr(ctx, nil, &attr); errno != 0 || attr.Size != 0 {
		t.Fatalf("doneFile.Getattr: errno=%v size=%d", errno, attr.Size)
	}
	rawDoneFH, _, errno := doneFile.Open(ctx, syscall.O_RDONLY)
	if errno != 0 {
		t.Fatalf("doneFile.Open(O_RDONLY): %v", errno)
	}
	doneRes, errno := rawDoneFH.(*staticFileHandle).Read(ctx, make([]byte, 8), 0)
	if errno != 0 || len(readFuseResult(t, doneRes, 8)) != 0 {
		t.Fatalf("doneFile Read should return empty EOF, got errno=%v", errno)
	}

	respDS, errno := respDir.Readdir(ctx)
	if errno != 0 {
		t.Fatalf("respDir.Readdir: %v", errno)
	}
	if _, ok := collectDirEntries(t, respDS)[slotID]; !ok {
		t.Fatalf("expected %s in respDir.Readdir", slotID)
	}
	respFileInode, errno := respDir.Lookup(ctx, slotID, &eOut)
	if errno != 0 || respFileInode == nil || eOut.Size == 0 {
		t.Fatalf("respDir.Lookup(done): errno=%v size=%d", errno, eOut.Size)
	}
	respFile := respFileInode.Operations().(*respFileNode)
	if errno := respFile.Getattr(ctx, nil, &attr); errno != 0 || attr.Size != eOut.Size {
		t.Fatalf("respFile.Getattr: errno=%v size=%d", errno, attr.Size)
	}
	rawRespFH, _, errno := respFile.Open(ctx, syscall.O_RDONLY)
	if errno != 0 {
		t.Fatalf("respFile.Open: %v", errno)
	}
	respFH := rawRespFH.(*respFileHandle)
	part1Res, errno := respFH.Read(ctx, make([]byte, 16), 0)
	if errno != 0 {
		t.Fatalf("respFH.Read part 1: %v", errno)
	}
	part1 := readFuseResult(t, part1Res, 16)
	part2Res, errno := respFH.Read(ctx, make([]byte, int(attr.Size)), int64(len(part1)))
	if errno != 0 {
		t.Fatalf("respFH.Read part 2: %v", errno)
	}
	part2 := readFuseResult(t, part2Res, int(attr.Size))
	fullResp := append(part1, part2...)
	var parsedResp remoteproto.ExecResponse
	if err := json.Unmarshal(fullResp, &parsedResp); err != nil || parsedResp.ReqID != slotID || parsedResp.Status != remoteproto.StatusCompleted {
		t.Fatalf("unexpected respFH content: %+v err=%v", parsedResp, err)
	}
	eofRes, errno := respFH.Read(ctx, make([]byte, 8), int64(len(fullResp)))
	if errno != 0 || len(readFuseResult(t, eofRes, 8)) != 0 {
		t.Fatalf("expected empty EOF from respFH.Read, got errno=%v", errno)
	}
	if errno := respFH.Release(ctx); errno != 0 {
		t.Fatalf("respFH.Release: %v", errno)
	}

	// Unlink via reqDirNode revokes doneFileNode.Open and respFileNode.Getattr/Open with ESTALE.
	if errno := reqDir.Unlink(ctx, slotID); errno != 0 {
		t.Fatalf("reqDir.Unlink: %v", errno)
	}
	if _, _, errno := doneFile.Open(ctx, syscall.O_RDONLY); errno != syscall.ESTALE {
		t.Fatalf("expected ESTALE for doneFile.Open after unlink, got %v", errno)
	}
	if errno := respFile.Getattr(ctx, nil, &attr); errno != syscall.ESTALE {
		t.Fatalf("expected ESTALE for respFile.Getattr after unlink, got %v", errno)
	}
	if _, _, errno := respFile.Open(ctx, syscall.O_RDONLY); errno != syscall.ESTALE {
		t.Fatalf("expected ESTALE for respFile.Open after unlink, got %v", errno)
	}
}

func TestDecodeGuestRequestValidation(t *testing.T) {
	validReq := mustMarshal(t, remoteproto.GuestRequest{
		Version:        remoteproto.ProtocolVersion,
		Executable:     "uname",
		Args:           []string{"-a"},
		CWD:            "/srv",
		ExecTimeoutSec: 30,
		StdinB64:       base64.StdEncoding.EncodeToString([]byte("hi")),
	})
	if greq, ok := decodeGuestRequest(validReq); !ok || greq.Executable != "uname" {
		t.Fatalf("expected valid GuestRequest to decode, got ok=%v req=%+v", ok, greq)
	}

	invalidCases := []struct {
		name string
		raw  []byte
	}{
		{"wrong_version_zero", mustMarshal(t, remoteproto.GuestRequest{Version: 0, Executable: "ls"})},
		{"wrong_version_two", mustMarshal(t, remoteproto.GuestRequest{Version: 2, Executable: "ls"})},
		{"empty_executable", mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: ""})},
		{"nul_in_executable", mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "ls\x00x"})},
		{"nul_in_args", mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "ls", Args: []string{"a\x00b"}})},
		{"nul_in_cwd", mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "ls", CWD: "/srv\x00x"})},
		{"negative_timeout", mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "ls", ExecTimeoutSec: -1})},
		{"invalid_base64", mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "cat", StdinB64: "%%%bad%%%"})},
		{"oversize_stdin", mustMarshal(t, remoteproto.GuestRequest{Version: 1, Executable: "cat", StdinB64: base64.StdEncoding.EncodeToString(make([]byte, remoteproto.MaxStdinBytes+1))})},
		{"unknown_json_field", []byte(`{"version":1,"executable":"ls","extra":true}`)},
		{"trailing_json", []byte(`{"version":1,"executable":"ls"}{}`)},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := decodeGuestRequest(tc.raw); ok {
				t.Fatalf("expected decodeGuestRequest to reject %s", tc.name)
			}
		})
	}
}

func TestBridgeNewMountWaitReaperAndSetupScript(t *testing.T) {
	tmpDir := t.TempDir()
	staticPath := filepath.Join(tmpDir, "static-elf")
	if err := os.WriteFile(staticPath, makeMinimalStaticELF(false), 0o700); err != nil {
		t.Fatal(err)
	}
	dynPath := filepath.Join(tmpDir, "dyn-elf")
	if err := os.WriteFile(dynPath, makeMinimalStaticELF(true), 0o700); err != nil {
		t.Fatal(err)
	}
	emptyPath := filepath.Join(tmpDir, "empty-elf")
	if err := os.WriteFile(emptyPath, nil, 0o700); err != nil {
		t.Fatal(err)
	}

	// ClientExePath happy path + Wait() on unmounted bridge + reaperLoop clean exit on Close().
	b, err := New(Options{
		ClientExePath:    staticPath,
		RequireStaticELF: true,
	})
	if err != nil {
		t.Fatalf("New with static ClientExePath failed: %v", err)
	}
	b.Wait()
	b.wg.Add(1)
	go b.reaperLoop()
	if err := b.Close(); err != nil {
		t.Fatalf("Close with pinned clientFile failed: %v", err)
	}

	// ClientExePath error paths: dynamic ELF, empty file, directory, missing file.
	if _, err := New(Options{ClientExePath: dynPath, RequireStaticELF: true}); err == nil || !strings.Contains(err.Error(), "static agbox binary") {
		t.Fatalf("expected dynamic ELF rejection, got %v", err)
	}
	if _, err := New(Options{ClientExePath: emptyPath, RequireStaticELF: true}); err == nil || !strings.Contains(err.Error(), "non-empty regular file") {
		t.Fatalf("expected empty file rejection, got %v", err)
	}
	if _, err := New(Options{ClientExePath: tmpDir, RequireStaticELF: true}); err == nil || !strings.Contains(err.Error(), "non-empty regular file") {
		t.Fatalf("expected directory rejection, got %v", err)
	}
	if _, err := New(Options{ClientExePath: filepath.Join(tmpDir, "missing"), RequireStaticELF: true}); err == nil || !strings.Contains(err.Error(), "open bridge client binary") {
		t.Fatalf("expected missing binary rejection, got %v", err)
	}
	if _, err := New(Options{
		ClientReader:     bytes.NewReader(makeMinimalStaticELF(true)),
		ClientSize:       256,
		RequireStaticELF: true,
	}); err == nil || !strings.Contains(err.Error(), "static agbox binary") {
		t.Fatalf("expected dynamic ClientReader rejection, got %v", err)
	}

	// Mount validation errors.
	bNoMnt, err := New(Options{ClientReader: bytes.NewReader(makeMinimalStaticELF(false)), ClientSize: 256})
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestBridge(t, bNoMnt)
	if err := bNoMnt.Mount(); err == nil || !strings.Contains(err.Error(), "mount directory") {
		t.Fatalf("expected empty MountDir error, got %v", err)
	}
	bNoSock, err := New(Options{MountDir: tmpDir, ClientReader: bytes.NewReader(makeMinimalStaticELF(false)), ClientSize: 256})
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestBridge(t, bNoSock)
	if err := bNoSock.Mount(); err == nil || !strings.Contains(err.Error(), "control socket path") {
		t.Fatalf("expected empty SockPath error, got %v", err)
	}

	// startControlSocket rejects non-socket file at SockPath.
	sockDir := filepath.Join(tmpDir, "sockdir")
	if err := os.Mkdir(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nonSock := filepath.Join(sockDir, "not-a-sock")
	if err := os.WriteFile(nonSock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	bBadSock, err := New(Options{MountDir: tmpDir, SockPath: nonSock, ClientReader: bytes.NewReader(makeMinimalStaticELF(false)), ClientSize: 256})
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestBridge(t, bBadSock)
	if err := bBadSock.Mount(); err == nil || !strings.Contains(err.Error(), "refusing non-socket path") {
		t.Fatalf("expected non-socket refusal on Mount, got %v", err)
	}

	// BuildGuestSetupScript passes POSIX sh -n syntax check.
	script := BuildGuestSetupScript()
	shCmd := exec.Command("sh", "-n")
	shCmd.Stdin = strings.NewReader(script)
	if out, err := shCmd.CombinedOutput(); err != nil {
		t.Fatalf("BuildGuestSetupScript failed sh -n: %v (out=%q)", err, string(out))
	}
	if !strings.Contains(script, "ln -sfn /home/agent/.agbox-remote/bin/agbox-remote /usr/local/bin/agbox-remote") {
		t.Fatalf("unexpected guest setup script: %q", script)
	}
}

func TestBridgeControlStreamStatusUpdateQueueOverflowAndClosing(t *testing.T) {
	staticELF := makeMinimalStaticELF(false)
	tmpDir := t.TempDir()
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmpDir, "remote.sock")
	b, err := New(Options{
		SockPath:         sockPath,
		ClientReader:     bytes.NewReader(staticELF),
		ClientSize:       int64(len(staticELF)),
		RequireStaticELF: true,
		DenyJitterMin:    time.Millisecond,
		DenyJitterMax:    2 * time.Millisecond,
		RatePerSec:       1000,
		RateBurst:        1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.startControlSocket(); err != nil {
		t.Fatal(err)
	}
	defer closeTestBridge(t, b)

	// Attach broker, test update_status + resp completion + invalid frame disconnect.
	conn, err := DialAttach(sockPath, "127.0.0.1:4000", "old@host", "/old.json")
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestConn(t, conn)

	if _, err := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
		Op:       "update_status",
		Peer:     "127.0.0.1:5000",
		RemoteID: "new@host",
		Policy:   "/new.json",
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	updated := false
	for time.Now().Before(deadline) {
		st, sErr := QueryStatus(sockPath)
		if sErr == nil && st.Attached && st.Peer == "127.0.0.1:5000" && st.RemoteID == "new@host" && st.Policy == "/new.json" {
			updated = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !updated {
		t.Fatal("update_status did not update bridge status")
	}

	// Submit slot and send resp frame over serveBrokerStream.
	slotID := "11111111111111111111111111111111"
	_, fh, errno := b.createSlot(slotID)
	if errno != 0 {
		t.Fatal(errno)
	}
	reqBytes := mustMarshal(t, remoteproto.GuestRequest{Version: remoteproto.ProtocolVersion, Executable: "echo"})
	if _, errno := b.writeSlot(fh, reqBytes, 0); errno != 0 {
		t.Fatal(errno)
	}
	if errno := b.flushSlot(fh); errno != 0 {
		t.Fatal(errno)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	typ, payload, _, err := remoteproto.ReadFrame(conn, remoteproto.PostAuthMaxFrameBytes)
	if err != nil || typ != "bridge" {
		t.Fatalf("expected req frame: typ=%q err=%v", typ, err)
	}
	var reqMsg remoteproto.BridgeMessage
	if err := remoteproto.DecodeStrict(payload, &reqMsg); err != nil || reqMsg.Op != "req" || reqMsg.SlotID != slotID {
		t.Fatalf("unexpected req msg: %+v err=%v", reqMsg, err)
	}
	resp := remoteproto.ExecResponse{
		ReqID:     slotID,
		Status:    remoteproto.StatusCompleted,
		ExitCode:  0,
		StdoutB64: base64.StdEncoding.EncodeToString([]byte("stream-ok\n")),
	}
	if _, err := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
		Op:       "resp",
		SlotID:   slotID,
		Response: &resp,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	completed := false
	for d := time.Now().Add(2 * time.Second); time.Now().Before(d); time.Sleep(10 * time.Millisecond) {
		b.mu.Lock()
		if sl := b.slots[slotID]; sl != nil && sl.state == slotDone {
			completed = true
		}
		b.mu.Unlock()
		if completed {
			break
		}
	}
	if !completed {
		t.Fatal("resp frame did not complete pending slot")
	}
	if errno := b.unlinkSlot(slotID); errno != 0 {
		t.Fatal(errno)
	}

	// Send wrong frame type to trigger serveBrokerStream disconnect and pending denial.
	slotBad := "22222222222222222222222222222222"
	_, fhBad, errno := b.createSlot(slotBad)
	if errno != 0 {
		t.Fatal(errno)
	}
	if _, errno := b.writeSlot(fhBad, reqBytes, 0); errno != 0 {
		t.Fatal(errno)
	}
	if errno := b.flushSlot(fhBad); errno != 0 {
		t.Fatal(errno)
	}
	if _, err := remoteproto.WriteFrame(conn, "wrong_type", map[string]string{"x": "y"}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		t.Fatal(err)
	}
	detached := false
	for d := time.Now().Add(2 * time.Second); time.Now().Before(d); time.Sleep(10 * time.Millisecond) {
		st, sErr := QueryStatus(sockPath)
		if sErr == nil && !st.Attached {
			detached = true
			break
		}
	}
	if !detached {
		t.Fatal("expected broker detach on invalid frame type")
	}
	if errno := b.unlinkSlot(slotBad); errno != 0 {
		t.Fatal(errno)
	}

	// Stalled broker sendCh overflow triggers detachBroker + denyAllPendingLocked.
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	f0 := os.NewFile(uintptr(fds[0]), "sp0")
	f1 := os.NewFile(uintptr(fds[1]), "sp1")
	c0, err := net.FileConn(f0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f0.Close(); err != nil {
		t.Fatal(err)
	}
	c1, err := net.FileConn(f1)
	if err != nil {
		t.Fatal(err)
	}
	if err := f1.Close(); err != nil {
		t.Fatal(err)
	}
	defer closeTestConn(t, c0)
	defer closeTestConn(t, c1)

	stalledSess := &brokerSession{
		conn:   c0.(*net.UnixConn),
		sendCh: make(chan remoteproto.BridgeMessage, 1),
		closed: make(chan struct{}),
	}
	stalledSess.sendCh <- remoteproto.BridgeMessage{Op: "fill"}
	b.mu.Lock()
	b.broker = stalledSess
	b.mu.Unlock()

	slotOverflow := "33333333333333333333333333333333"
	_, fhOv, errno := b.createSlot(slotOverflow)
	if errno != 0 {
		t.Fatal(errno)
	}
	if _, errno := b.writeSlot(fhOv, reqBytes, 0); errno != 0 {
		t.Fatal(errno)
	}
	if errno := b.flushSlot(fhOv); errno != 0 {
		t.Fatal(errno)
	}
	b.mu.Lock()
	gotBroker := b.broker
	slOv := b.slots[slotOverflow]
	ovState := slOv.state
	b.mu.Unlock()
	if gotBroker != nil || ovState != slotDone {
		t.Fatalf("expected stalled broker detach and pending denial, got broker=%v state=%v", gotBroker, ovState)
	}
	if errno := b.unlinkSlot(slotOverflow); errno != 0 {
		t.Fatal(errno)
	}

	// Attach while b.closing == true returns attach_err without attaching.
	fds2, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	sf0 := os.NewFile(uintptr(fds2[0]), "sp2_0")
	sf1 := os.NewFile(uintptr(fds2[1]), "sp2_1")
	sc0, err := net.FileConn(sf0)
	if err != nil {
		t.Fatal(err)
	}
	if err := sf0.Close(); err != nil {
		t.Fatal(err)
	}
	sc1, err := net.FileConn(sf1)
	if err != nil {
		t.Fatal(err)
	}
	if err := sf1.Close(); err != nil {
		t.Fatal(err)
	}
	defer closeTestConn(t, sc0)
	defer closeTestConn(t, sc1)

	b.mu.Lock()
	b.closing = true
	b.mu.Unlock()
	doneHandle := make(chan struct{})
	go func() {
		defer close(doneHandle)
		b.handleControlConn(sc0.(*net.UnixConn), os.Geteuid())
	}()
	if _, err := remoteproto.WriteFrame(sc1, "bridge", remoteproto.BridgeMessage{Op: "attach"}, statusQueryMaxBytes); err != nil {
		t.Fatal(err)
	}
	rTyp, rPayload, _, err := remoteproto.ReadFrame(sc1, remoteproto.PostAuthMaxFrameBytes)
	if err != nil || rTyp != "bridge" {
		t.Fatalf("expected attach_err reply while closing, got typ=%q err=%v", rTyp, err)
	}
	var attachReply remoteproto.BridgeMessage
	if err := remoteproto.DecodeStrict(rPayload, &attachReply); err != nil || attachReply.Op != "attach_err" || !strings.Contains(attachReply.Error, "closing") {
		t.Fatalf("unexpected closing attach reply: %+v err=%v", attachReply, err)
	}
	<-doneHandle
	b.mu.Lock()
	b.closing = false
	if b.broker != nil {
		t.Fatal("expected broker to remain nil when closing")
	}
	b.mu.Unlock()
}

func TestQueryStatusAndDialAttachBadReplies(t *testing.T) {
	serveOneReply := func(t *testing.T, handler func(conn net.Conn) error) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		sockPath := filepath.Join(dir, "mock.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sockPath, 0o600); err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 1)
		t.Cleanup(func() {
			closeTestConn(t, ln)
			if hErr := <-errCh; hErr != nil {
				t.Errorf("mock reply handler error: %v", hErr)
			}
		})
		go func() {
			conn, aErr := ln.Accept()
			if aErr != nil {
				errCh <- aErr
				return
			}
			defer func() {
				// Ignore close error on mock test server connection cleanup.
				_ = conn.Close()
			}()
			errCh <- handler(conn)
		}()
		return sockPath
	}

	// QueryStatus rejects wrong frame type.
	sockWrongStatus := serveOneReply(t, func(conn net.Conn) error {
		if _, _, _, err := remoteproto.ReadFrame(conn, statusQueryMaxBytes); err != nil {
			return err
		}
		_, err := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{Op: "noop"}, statusQueryMaxBytes)
		return err
	})
	if _, err := QueryStatus(sockWrongStatus); err == nil || !strings.Contains(err.Error(), "unexpected bridge status frame") {
		t.Fatalf("expected unexpected status frame error, got %v", err)
	}

	// DialAttach rejects wrong frame type.
	sockWrongAttach := serveOneReply(t, func(conn net.Conn) error {
		if _, _, _, err := remoteproto.ReadFrame(conn, statusQueryMaxBytes); err != nil {
			return err
		}
		_, err := remoteproto.WriteFrame(conn, "status", remoteproto.BridgeStatus{}, statusQueryMaxBytes)
		return err
	})
	if _, err := DialAttach(sockWrongAttach, "p", "r", ""); err == nil || !strings.Contains(err.Error(), "unexpected bridge attach reply") {
		t.Fatalf("expected unexpected attach reply error, got %v", err)
	}

	// DialAttach rejects unexpected Op.
	sockWrongOp := serveOneReply(t, func(conn net.Conn) error {
		if _, _, _, err := remoteproto.ReadFrame(conn, statusQueryMaxBytes); err != nil {
			return err
		}
		_, err := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{Op: "weird"}, statusQueryMaxBytes)
		return err
	})
	if _, err := DialAttach(sockWrongOp, "p", "r", ""); err == nil || !strings.Contains(err.Error(), "unexpected bridge attach status") {
		t.Fatalf("expected unexpected attach status error, got %v", err)
	}
}

func TestWritePrivateFileReadTailStartSubprocessAndRunMain(t *testing.T) {
	tmpDir := t.TempDir()

	// writePrivateFileNoFollow writes regular 0600 file and rejects symlink with ELOOP.
	regPath := filepath.Join(tmpDir, "priv.pid")
	if err := writePrivateFileNoFollow(regPath, []byte("12345\n")); err != nil {
		t.Fatalf("writePrivateFileNoFollow regular: %v", err)
	}
	info, err := os.Lstat(regPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file, got mode=%o err=%v", info.Mode().Perm(), err)
	}
	symPath := filepath.Join(tmpDir, "sym.pid")
	if err := os.Symlink(regPath, symPath); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFileNoFollow(symPath, []byte("evil\n")); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("expected ELOOP for symlink writePrivateFileNoFollow, got %v", err)
	}

	// readTailFile trims small file, returns empty for missing/symlink/dir, and caps > 4 KiB to tail.
	if got := readTailFile(regPath); got != "12345" {
		t.Fatalf("expected trimmed 12345, got %q", got)
	}
	if got := readTailFile(filepath.Join(tmpDir, "missing")); got != "" {
		t.Fatalf("expected empty for missing tail file, got %q", got)
	}
	if got := readTailFile(symPath); got != "" {
		t.Fatalf("expected empty for symlink tail file, got %q", got)
	}
	if got := readTailFile(tmpDir); got != "" {
		t.Fatalf("expected empty for directory tail file, got %q", got)
	}
	bigLog := filepath.Join(tmpDir, "big.err")
	bigContent := strings.Repeat("A", errLogTailMaxBytes*2) + "TAIL-SENTINEL\n"
	if err := os.WriteFile(bigLog, []byte(bigContent), 0o600); err != nil {
		t.Fatal(err)
	}
	tail := readTailFile(bigLog)
	if len(tail) > errLogTailMaxBytes || !strings.HasSuffix(tail, "TAIL-SENTINEL") {
		t.Fatalf("expected capped tail ending in TAIL-SENTINEL, got len=%d suffix=%q", len(tail), tail[max(0, len(tail)-20):])
	}

	// StartSubprocess validation and early-exit failure using a real shell script.
	if _, err := StartSubprocess("", "/a", "/b", "/c", false); err == nil {
		t.Fatal("expected error for missing StartSubprocess args")
	}
	failScript := filepath.Join(tmpDir, "fail-bridge.sh")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\necho 'synthetic-bridge-err' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	mntDir := filepath.Join(tmpDir, "mnt")
	pidFile := filepath.Join(tmpDir, "bridge.pid")
	// Place a regular file at sockPath to verify failed-start cleanup refuses to delete non-sockets.
	nonSock := filepath.Join(tmpDir, "keep-regular")
	if err := os.WriteFile(nonSock, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StartSubprocess(failScript, mntDir, nonSock, pidFile, true); err == nil || !strings.Contains(err.Error(), "synthetic-bridge-err") {
		t.Fatalf("expected early-exit stderr detail from StartSubprocess, got %v", err)
	}
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Fatalf("expected pidFile removed after early exit, got err=%v", err)
	}
	if _, err := os.Stat(nonSock); err != nil {
		t.Fatalf("expected cleanup not to remove non-socket path: %v", err)
	}

	// RunMain flag validation, trailing args, and uint32 bounds checks.
	if rc := RunMain([]string{"-unknown-flag"}); rc != 2 {
		t.Fatalf("expected exit 2 for unknown RunMain flag, got %d", rc)
	}
	if rc := RunMain([]string{"-mnt", mntDir, "-sock", nonSock}); rc != 2 {
		t.Fatalf("expected exit 2 when -bridge omitted, got %d", rc)
	}
	if rc := RunMain([]string{"-bridge", "-mnt", mntDir, "-sock", nonSock, "extra-arg"}); rc != 2 {
		t.Fatalf("expected exit 2 for trailing positional arg, got %d", rc)
	}
	if rc := RunMain([]string{"-bridge", "-mnt", mntDir, "-sock", nonSock, "-guest-uid", "4294967296"}); rc != 2 {
		t.Fatalf("expected exit 2 for uint32 overflow -guest-uid, got %d", rc)
	}
	if rc := RunMain([]string{"-bridge", "-mnt", mntDir, "-sock", nonSock, "-guest-gid", "4294967296"}); rc != 2 {
		t.Fatalf("expected exit 2 for uint32 overflow -guest-gid, got %d", rc)
	}
}
