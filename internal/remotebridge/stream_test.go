package remotebridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agbox/internal/remoteproto"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

func newTestStreamBridge(t *testing.T, nowFn func() time.Time) *Bridge {
	t.Helper()
	staticELF := makeMinimalStaticELF(false)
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
		Now:              nowFn,
	})
	if err != nil {
		t.Fatalf("New bridge failed: %v", err)
	}
	return b
}

func TestBridgeStaticInodesUnique(t *testing.T) {
	b := newTestStreamBridge(t, time.Now)
	defer closeTestBridge(t, b)

	root := &bridgeRootNode{b: b}
	rootDS, errno := root.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("root Readdir errno=%d", errno)
	}
	defer rootDS.Close()

	seen := make(map[uint64]string)
	var streamIno uint64
	for rootDS.HasNext() {
		ent, err := rootDS.Next()
		if err != 0 {
			t.Fatalf("root Readdir Next errno=%d", err)
		}
		if prev, dup := seen[ent.Ino]; dup {
			t.Fatalf("duplicate static inode %d for %q and %q", ent.Ino, prev, ent.Name)
		}
		seen[ent.Ino] = "/" + ent.Name
		if ent.Name == "stream" {
			streamIno = ent.Ino
		}
	}
	if streamIno != 8 {
		t.Fatalf("expected stream dir inode 8, got %d", streamIno)
	}

	binNode := &binDirNode{b: b}
	binDS, errno := binNode.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("bin Readdir errno=%d", errno)
	}
	defer binDS.Close()

	for binDS.HasNext() {
		ent, err := binDS.Next()
		if err != 0 {
			t.Fatalf("bin Readdir Next errno=%d", err)
		}
		if prev, dup := seen[ent.Ino]; dup {
			t.Fatalf("duplicate static inode %d for %q and bin/%q", ent.Ino, prev, ent.Name)
		}
		seen[ent.Ino] = "/bin/" + ent.Name
	}
}

type slotStreamReader struct {
	ss *slotStream
}

func (r *slotStreamReader) Read(p []byte) (int, error) {
	return r.ss.readOut(p)
}

func TestStreamSlotBackpressureNoSilentDrop(t *testing.T) {
	ss := newSlotStream()

	const (
		chunkSize  = 32 * 1024
		chunkCount = 24 // 768 KiB > 512 KiB streamOutQueueCapBytes
	)

	var expected bytes.Buffer
	producerDone := make(chan bool, 1)
	go func() {
		allOK := true
		for i := 0; i < chunkCount; i++ {
			payload := bytes.Repeat([]byte{byte('a' + (i % 26))}, chunkSize)
			if !ss.enqueueOut(EncodeStreamFrame(StreamFrameStdout, payload)) {
				allOK = false
				break
			}
		}
		ss.finishWithExit(remoteproto.ExecExitPayload{
			ReqID:    "slot1",
			Status:   remoteproto.StatusCompleted,
			ExitCode: 0,
		})
		producerDone <- allOK
	}()

	for i := 0; i < chunkCount; i++ {
		expected.Write(bytes.Repeat([]byte{byte('a' + (i % 26))}, chunkSize))
	}

	rdr := &slotStreamReader{ss: ss}
	var got bytes.Buffer
	var gotExit remoteproto.ExecExitPayload
	seenExit := false
	for {
		ft, payload, err := ReadStreamFrame(rdr)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("ReadStreamFrame failed: %v", err)
		}
		switch ft {
		case StreamFrameStdout:
			got.Write(payload)
		case StreamFrameExit:
			if err := json.Unmarshal(payload, &gotExit); err != nil {
				t.Fatalf("unmarshal exit payload: %v", err)
			}
			seenExit = true
		default:
			t.Fatalf("unexpected frame type %d", ft)
		}
	}

	if ok := <-producerDone; !ok {
		t.Fatal("enqueueOut returned false during active stream")
	}
	if !seenExit || gotExit.Status != remoteproto.StatusCompleted || gotExit.ExitCode != 0 {
		t.Fatalf("unexpected exit payload: seen=%v payload=%+v", seenExit, gotExit)
	}
	if !bytes.Equal(got.Bytes(), expected.Bytes()) {
		t.Fatalf("stream output mismatch: got %d bytes, want %d bytes", got.Len(), expected.Len())
	}
}

func TestStreamSlotBlockedEnqueueUnblocksOnRevoke(t *testing.T) {
	ss := newSlotStream()
	bigFrame := EncodeStreamFrame(StreamFrameStdout, make([]byte, 200*1024))
	// Fill queue to 400 KiB so the third 200 KiB frame waits for space.
	if !ss.enqueueOut(bigFrame) {
		t.Fatal("first enqueueOut call should succeed")
	}
	if !ss.enqueueOut(bigFrame) {
		t.Fatal("second enqueueOut call should succeed")
	}
	done := make(chan bool, 1)
	go func() {
		done <- ss.enqueueOut(bigFrame)
	}()
	time.Sleep(20 * time.Millisecond)
	ss.revoke()

	select {
	case ok := <-done:
		if ok {
			t.Fatal("expected blocked enqueueOut to return false after revoke")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("enqueueOut deadlocked after revoke")
	}
}

func TestStreamHandleWriteMonotonicSeq(t *testing.T) {
	b := newTestStreamBridge(t, time.Now)
	defer closeTestBridge(t, b)

	slotID := "0123456789abcdef0123456789abcdef"
	sl, fh, errno := b.createSlot(slotID)
	if errno != 0 {
		t.Fatalf("createSlot errno=%d", errno)
	}
	rawReq := mustMarshal(t, remoteproto.GuestRequest{
		Version:    remoteproto.ProtocolVersion,
		Executable: "cat",
		Stream:     true,
	})
	if _, errno := b.writeSlot(fh, rawReq, 0); errno != 0 {
		t.Fatalf("writeSlot errno=%d", errno)
	}

	sess := &brokerSession{
		sendCh: make(chan remoteproto.BridgeMessage, 32),
		closed: make(chan struct{}),
	}
	b.mu.Lock()
	b.broker = sess
	b.mu.Unlock()

	if errno := b.flushSlot(fh); errno != 0 {
		t.Fatalf("flushSlot errno=%d", errno)
	}
	// Drain the initial req message from sendCh.
	select {
	case msg := <-sess.sendCh:
		if msg.Op != "req" {
			t.Fatalf("expected req message, got %q", msg.Op)
		}
	default:
		t.Fatal("expected req message on broker sendCh")
	}

	b.StartStreamSlot(slotID)
	if sl.state != slotStreaming || sl.stream == nil {
		t.Fatalf("expected slotStreaming state, got %v", sl.state)
	}

	inNode := &streamFileNode{b: b, slotID: slotID, isIn: true}
	hRaw, _, errno := inNode.Open(context.Background(), syscall.O_WRONLY)
	if errno != 0 {
		t.Fatalf("open stream .in errno=%d", errno)
	}
	inHandle := hRaw.(*streamFileHandle)

	// Write 130 KiB so Write splits it into 3 chunks (64 KiB + 64 KiB + 2 KiB).
	payload := bytes.Repeat([]byte("Z"), 2*remoteproto.MaxStreamChunkBytes+2048)
	n, errno := inHandle.Write(context.Background(), payload, 0)
	if errno != 0 || int(n) != len(payload) {
		t.Fatalf("Write returned n=%d errno=%d, want %d", n, errno, len(payload))
	}
	if errno := inHandle.Release(context.Background()); errno != 0 {
		t.Fatalf("Release errno=%d", errno)
	}

	var reassembled bytes.Buffer
	var lastSeq uint64
	gotEOF := false
	for i := 0; i < 4; i++ {
		select {
		case msg := <-sess.sendCh:
			if msg.Op != "stream_stdin" || msg.Chunk == nil {
				t.Fatalf("unexpected broker message: %+v", msg)
			}
			if msg.Chunk.Seq != lastSeq+1 {
				t.Fatalf("expected strictly monotonic Seq %d, got %d", lastSeq+1, msg.Chunk.Seq)
			}
			lastSeq = msg.Chunk.Seq
			if msg.Chunk.EOF {
				gotEOF = true
				continue
			}
			dec, err := base64.StdEncoding.DecodeString(msg.Chunk.DataB64)
			if err != nil {
				t.Fatalf("decode chunk %d: %v", i, err)
			}
			reassembled.Write(dec)
		default:
			t.Fatalf("expected 4 stream_stdin messages, missing index %d", i)
		}
	}
	if !gotEOF {
		t.Fatal("expected final EOF chunk on Release")
	}
	if !bytes.Equal(reassembled.Bytes(), payload) {
		t.Fatalf("reassembled stdin mismatch: got %d bytes, want %d", reassembled.Len(), len(payload))
	}
}

func TestStreamDirNodesAndHandleErrors(t *testing.T) {
	b := newTestStreamBridge(t, time.Now)
	defer closeTestBridge(t, b)

	slotID := "abcdef0123456789abcdef0123456789"
	if id, isIn, ok := parseStreamNodeName(slotID + ".in"); !ok || !isIn || id != slotID {
		t.Fatalf("parseStreamNodeName(.in) failed: id=%q isIn=%v ok=%v", id, isIn, ok)
	}
	if id, isIn, ok := parseStreamNodeName(slotID + ".out"); !ok || isIn || id != slotID {
		t.Fatalf("parseStreamNodeName(.out) failed: id=%q isIn=%v ok=%v", id, isIn, ok)
	}
	if _, _, ok := parseStreamNodeName("bad.txt"); ok {
		t.Fatal("expected parseStreamNodeName to reject bad.txt")
	}

	_, fh, errno := b.createSlot(slotID)
	if errno != 0 {
		t.Fatalf("createSlot errno=%d", errno)
	}
	rawReq := mustMarshal(t, remoteproto.GuestRequest{
		Version:    remoteproto.ProtocolVersion,
		Executable: "cat",
		Stream:     true,
	})
	if _, errno := b.writeSlot(fh, rawReq, 0); errno != 0 {
		t.Fatalf("writeSlot errno=%d", errno)
	}
	b.mu.Lock()
	b.broker = &brokerSession{sendCh: make(chan remoteproto.BridgeMessage, 8), closed: make(chan struct{})}
	b.mu.Unlock()
	if errno := b.flushSlot(fh); errno != 0 {
		t.Fatalf("flushSlot errno=%d", errno)
	}
	b.StartStreamSlot(slotID)

	dirNode := &streamDirNode{b: b}
	var dirAttr fuse.AttrOut
	if errno := dirNode.Getattr(context.Background(), nil, &dirAttr); errno != 0 || dirAttr.Mode != fuse.S_IFDIR|0o500 {
		t.Fatalf("streamDirNode.Getattr errno=%d mode=%o", errno, dirAttr.Mode)
	}
	ds, errno := dirNode.Readdir(context.Background())
	if errno != 0 {
		t.Fatalf("streamDirNode.Readdir errno=%d", errno)
	}
	defer ds.Close()
	names := make(map[string]bool)
	for ds.HasNext() {
		ent, err := ds.Next()
		if err != 0 {
			t.Fatalf("streamDirNode.Readdir Next errno=%d", err)
		}
		names[ent.Name] = true
	}
	if !names[slotID+".in"] || !names[slotID+".out"] {
		t.Fatalf("expected .in and .out entries in stream/, got %v", names)
	}

	inNode := &streamFileNode{b: b, slotID: slotID, isIn: true}
	outNode := &streamFileNode{b: b, slotID: slotID, isIn: false}

	// Setattr rejects UID, GID, and setuid changes, and allows benign setattr.
	var attrOut fuse.AttrOut
	if errno := inNode.Setattr(context.Background(), nil, &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_UID}}, &attrOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM on UID Setattr, got %d", errno)
	}
	if errno := inNode.Setattr(context.Background(), nil, &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_GID}}, &attrOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM on GID Setattr, got %d", errno)
	}
	if errno := inNode.Setattr(context.Background(), nil, &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{Valid: fuse.FATTR_MODE, Mode: syscall.S_ISUID | 0o200}}, &attrOut); errno != syscall.EPERM {
		t.Fatalf("expected EPERM on setuid Setattr, got %d", errno)
	}
	if errno := inNode.Setattr(context.Background(), nil, &fuse.SetAttrIn{}, &attrOut); errno != 0 || attrOut.Mode != fuse.S_IFREG|0o200 {
		t.Fatalf("expected benign Setattr to succeed, got errno=%d mode=%o", errno, attrOut.Mode)
	}

	// Open enforces access mode and single-open EBUSY.
	if _, _, errno := inNode.Open(context.Background(), syscall.O_RDONLY); errno != syscall.EACCES {
		t.Fatalf("expected EACCES for O_RDONLY on .in, got %d", errno)
	}
	if _, _, errno := outNode.Open(context.Background(), syscall.O_WRONLY); errno != syscall.EACCES {
		t.Fatalf("expected EACCES for O_WRONLY on .out, got %d", errno)
	}
	inRaw, _, errno := inNode.Open(context.Background(), syscall.O_WRONLY)
	if errno != 0 {
		t.Fatalf("open .in failed: %d", errno)
	}
	if _, _, errno := inNode.Open(context.Background(), syscall.O_WRONLY); errno != syscall.EBUSY {
		t.Fatalf("expected EBUSY on second .in open, got %d", errno)
	}
	outRaw, _, errno := outNode.Open(context.Background(), syscall.O_RDONLY)
	if errno != 0 {
		t.Fatalf("open .out failed: %d", errno)
	}
	if _, _, errno := outNode.Open(context.Background(), syscall.O_RDONLY); errno != syscall.EBUSY {
		t.Fatalf("expected EBUSY on second .out open, got %d", errno)
	}

	inH := inRaw.(*streamFileHandle)
	outH := outRaw.(*streamFileHandle)

	if _, errno := inH.Read(context.Background(), make([]byte, 16), 0); errno != syscall.EBADF {
		t.Fatalf("expected EBADF reading .in, got %d", errno)
	}
	if _, errno := outH.Write(context.Background(), []byte("x"), 0); errno != syscall.EBADF {
		t.Fatalf("expected EBADF writing .out, got %d", errno)
	}

	// Exceeding MaxStreamBytesLimit fails with EFBIG.
	inH.ss.mu.Lock()
	inH.ss.inBytes = remoteproto.MaxStreamBytesLimit
	inH.ss.mu.Unlock()
	if _, errno := inH.Write(context.Background(), []byte("x"), 0); errno != syscall.EFBIG {
		t.Fatalf("expected EFBIG at MaxStreamBytesLimit, got %d", errno)
	}

	if errno := inH.Release(context.Background()); errno != 0 {
		t.Fatalf("release .in errno=%d", errno)
	}
	if errno := outH.Release(context.Background()); errno != 0 {
		t.Fatalf("release .out errno=%d", errno)
	}
}

func TestReapExpiredFinishedStreamSlot(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	b := newTestStreamBridge(t, func() time.Time { return now })
	defer closeTestBridge(t, b)

	activeID := "11111111111111111111111111111111"
	finishedID := "22222222222222222222222222222222"

	b.mu.Lock()
	b.broker = &brokerSession{sendCh: make(chan remoteproto.BridgeMessage, 16), closed: make(chan struct{})}
	b.mu.Unlock()

	for _, id := range []string{activeID, finishedID} {
		_, fh, errno := b.createSlot(id)
		if errno != 0 {
			t.Fatalf("createSlot(%s) errno=%d", id, errno)
		}
		rawReq := mustMarshal(t, remoteproto.GuestRequest{
			Version:    remoteproto.ProtocolVersion,
			Executable: "cat",
			Stream:     true,
		})
		if _, errno := b.writeSlot(fh, rawReq, 0); errno != 0 {
			t.Fatalf("writeSlot(%s) errno=%d", id, errno)
		}
		if errno := b.flushSlot(fh); errno != 0 {
			t.Fatalf("flushSlot(%s) errno=%d", id, errno)
		}
		b.StartStreamSlot(id)
	}

	// Finish only finishedID so activeID remains in progress with zero doneAt.
	b.FinishStreamSlot(finishedID, remoteproto.ExecExitPayload{
		ReqID:    finishedID,
		Status:   remoteproto.StatusCompleted,
		ExitCode: 0,
	})

	// Before DoneTTL, neither slot is reaped.
	b.ReapExpired(now.Add(59 * time.Second))
	b.mu.Lock()
	_, activeStill := b.slots[activeID]
	_, finishedStill := b.slots[finishedID]
	b.mu.Unlock()
	if !activeStill || !finishedStill {
		t.Fatalf("slots reaped too early: active=%v finished=%v", activeStill, finishedStill)
	}

	// At DoneTTL, finishedID is reaped while activeID stays alive.
	b.ReapExpired(now.Add(60 * time.Second))
	b.mu.Lock()
	_, activeStill = b.slots[activeID]
	_, finishedStill = b.slots[finishedID]
	b.mu.Unlock()
	if !activeStill {
		t.Fatal("active streaming slot should not be reaped")
	}
	if finishedStill {
		t.Fatal("finished streaming slot should be reaped after DoneTTL")
	}
}

func TestStreamStdinLargeBackpressureAndEOF(t *testing.T) {
	b := newTestStreamBridge(t, time.Now)
	defer closeTestBridge(t, b)

	slotID := "33333333333333333333333333333333"
	_, fh, errno := b.createSlot(slotID)
	if errno != 0 {
		t.Fatalf("createSlot errno=%d", errno)
	}
	rawReq := mustMarshal(t, remoteproto.GuestRequest{
		Version:    remoteproto.ProtocolVersion,
		Executable: "cat",
		Stream:     true,
	})
	if _, errno := b.writeSlot(fh, rawReq, 0); errno != 0 {
		t.Fatalf("writeSlot errno=%d", errno)
	}
	// Use a small sendCh (4 slots) to force backpressure on a 4 MiB write (128 x 32 KiB chunks).
	sess := &brokerSession{
		sendCh: make(chan remoteproto.BridgeMessage, 4),
		closed: make(chan struct{}),
	}
	b.mu.Lock()
	b.broker = sess
	b.mu.Unlock()
	if errno := b.flushSlot(fh); errno != 0 {
		t.Fatalf("flushSlot errno=%d", errno)
	}
	// Drain initial req frame.
	<-sess.sendCh
	b.StartStreamSlot(slotID)

	inNode := &streamFileNode{b: b, slotID: slotID, isIn: true}
	hRaw, _, errno := inNode.Open(context.Background(), syscall.O_WRONLY)
	if errno != 0 {
		t.Fatalf("open stream .in errno=%d", errno)
	}
	inHandle := hRaw.(*streamFileHandle)

	const totalBytes = 4 * 1024 * 1024
	const chunkSize = 32 * 1024
	want := bytes.Repeat([]byte("A"), totalBytes)

	var got bytes.Buffer
	gotEOF := false
	doneDrain := make(chan error, 1)
	go func() {
		var lastSeq uint64
		for {
			msg := <-sess.sendCh
			if msg.Op != "stream_stdin" || msg.Chunk == nil {
				continue
			}
			if msg.Chunk.Seq != lastSeq+1 {
				doneDrain <- fmt.Errorf("non-monotonic seq: got %d want %d", msg.Chunk.Seq, lastSeq+1)
				return
			}
			lastSeq = msg.Chunk.Seq
			if msg.Chunk.EOF {
				gotEOF = true
				doneDrain <- nil
				return
			}
			dec, err := base64.StdEncoding.DecodeString(msg.Chunk.DataB64)
			if err != nil {
				doneDrain <- err
				return
			}
			got.Write(dec)
		}
	}()

	for off := 0; off < totalBytes; off += chunkSize {
		n, wErrno := inHandle.Write(context.Background(), want[off:off+chunkSize], int64(off))
		if wErrno != 0 || int(n) != chunkSize {
			t.Fatalf("Write at offset %d failed: n=%d errno=%d", off, n, wErrno)
		}
	}
	if rErrno := inHandle.Release(context.Background()); rErrno != 0 {
		t.Fatalf("Release errno=%d", rErrno)
	}
	if err := <-doneDrain; err != nil {
		t.Fatalf("drain failed: %v", err)
	}
	if !gotEOF {
		t.Fatal("expected final EOF chunk")
	}
	if got.Len() != totalBytes {
		t.Fatalf("received %d bytes, want %d", got.Len(), totalBytes)
	}
}

func TestPushStreamChunkAndBackpressureTimeout(t *testing.T) {
	b := newTestStreamBridge(t, time.Now)
	defer closeTestBridge(t, b)

	slotID := "44444444444444444444444444444444"
	sl, fh, errno := b.createSlot(slotID)
	if errno != 0 {
		t.Fatalf("createSlot errno=%d", errno)
	}
	rawReq := mustMarshal(t, remoteproto.GuestRequest{
		Version:    remoteproto.ProtocolVersion,
		Executable: "cat",
		Stream:     true,
	})
	if _, errno := b.writeSlot(fh, rawReq, 0); errno != 0 {
		t.Fatalf("writeSlot errno=%d", errno)
	}
	b.mu.Lock()
	b.broker = &brokerSession{sendCh: make(chan remoteproto.BridgeMessage, 8), closed: make(chan struct{})}
	b.mu.Unlock()
	if errno := b.flushSlot(fh); errno != 0 {
		t.Fatalf("flushSlot errno=%d", errno)
	}
	b.StartStreamSlot(slotID)

	// Push stdout and stderr chunks and verify both arrive on .out.
	b.PushStreamChunk(slotID, false, remoteproto.StreamChunkPayload{
		ReqID:   slotID,
		Seq:     1,
		DataB64: base64.StdEncoding.EncodeToString([]byte("out-data")),
	})
	b.PushStreamChunk(slotID, true, remoteproto.StreamChunkPayload{
		ReqID:   slotID,
		Seq:     2,
		DataB64: base64.StdEncoding.EncodeToString([]byte("err-data")),
	})
	// Invalid base64, empty data, and unknown slot are ignored safely.
	b.PushStreamChunk(slotID, false, remoteproto.StreamChunkPayload{ReqID: slotID, Seq: 3, DataB64: "%%%invalid%%%"})
	b.PushStreamChunk(slotID, false, remoteproto.StreamChunkPayload{ReqID: slotID, Seq: 4, DataB64: ""})
	b.PushStreamChunk("ffffffffffffffffffffffffffffffff", false, remoteproto.StreamChunkPayload{
		ReqID:   "ffffffffffffffffffffffffffffffff",
		Seq:     1,
		DataB64: base64.StdEncoding.EncodeToString([]byte("ignored")),
	})

	rdr := &slotStreamReader{ss: sl.stream}
	ft1, p1, err := ReadStreamFrame(rdr)
	if err != nil || ft1 != StreamFrameStdout || string(p1) != "out-data" {
		t.Fatalf("first frame = (%d, %q, %v), want stdout/out-data", ft1, string(p1), err)
	}
	ft2, p2, err := ReadStreamFrame(rdr)
	if err != nil || ft2 != StreamFrameStderr || string(p2) != "err-data" {
		t.Fatalf("second frame = (%d, %q, %v), want stderr/err-data", ft2, string(p2), err)
	}

	// Verify backpressure timeout revokes the stalled stream instead of deadlocking serveBrokerStream.
	sl.stream.mu.Lock()
	sl.stream.outWaitTimeout = 40 * time.Millisecond
	sl.stream.mu.Unlock()

	bigChunk := remoteproto.StreamChunkPayload{
		ReqID:   slotID,
		Seq:     5,
		DataB64: base64.StdEncoding.EncodeToString(make([]byte, 200*1024)),
	}
	// First two 200 KiB chunks fit under 512 KiB streamOutQueueCapBytes.
	b.PushStreamChunk(slotID, false, bigChunk)
	b.PushStreamChunk(slotID, false, bigChunk)

	// Third 200 KiB chunk hits backpressure and must wake up after outWaitTimeout.
	done := make(chan struct{})
	go func() {
		b.PushStreamChunk(slotID, false, bigChunk)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("PushStreamChunk deadlocked on stalled guest reader")
	}

	sl.stream.mu.Lock()
	revoked := sl.stream.revoked
	eof := sl.stream.eof
	sl.stream.mu.Unlock()
	if !revoked || !eof {
		t.Fatalf("expected stalled stream to be revoked and eof, got revoked=%v eof=%v", revoked, eof)
	}
	if _, err := sl.stream.readOut(make([]byte, 64)); !errors.Is(err, syscall.ESTALE) {
		t.Fatalf("expected ESTALE after backpressure revocation, got %v", err)
	}
}

func TestPushStreamChunkBackpressureSendsCancel(t *testing.T) {
	b := newTestStreamBridge(t, time.Now)
	defer closeTestBridge(t, b)

	slotID := "66666666666666666666666666666666"
	sl, fh, errno := b.createSlot(slotID)
	if errno != 0 {
		t.Fatalf("createSlot errno=%d", errno)
	}
	rawReq := mustMarshal(t, remoteproto.GuestRequest{
		Version:    remoteproto.ProtocolVersion,
		Executable: "cat",
		Stream:     true,
	})
	if _, errno := b.writeSlot(fh, rawReq, 0); errno != 0 {
		t.Fatalf("writeSlot errno=%d", errno)
	}
	sess := &brokerSession{
		sendCh: make(chan remoteproto.BridgeMessage, 8),
		closed: make(chan struct{}),
	}
	b.mu.Lock()
	b.broker = sess
	b.mu.Unlock()

	if errno := b.flushSlot(fh); errno != 0 {
		t.Fatalf("flushSlot errno=%d", errno)
	}
	select {
	case msg := <-sess.sendCh:
		if msg.Op != "req" {
			t.Fatalf("expected req message, got %q", msg.Op)
		}
	default:
		t.Fatal("expected initial req message on broker sendCh")
	}

	b.StartStreamSlot(slotID)
	sl.stream.mu.Lock()
	sl.stream.outWaitTimeout = 30 * time.Millisecond
	sl.stream.mu.Unlock()

	bigChunk := remoteproto.StreamChunkPayload{
		ReqID:   slotID,
		Seq:     1,
		DataB64: base64.StdEncoding.EncodeToString(make([]byte, 200*1024)),
	}
	b.PushStreamChunk(slotID, false, bigChunk)
	b.PushStreamChunk(slotID, false, bigChunk)
	b.PushStreamChunk(slotID, false, bigChunk)

	select {
	case msg := <-sess.sendCh:
		if msg.Op != "cancel" || msg.SlotID != slotID {
			t.Fatalf("got broker message %+v, want cancel for slot %s", msg, slotID)
		}
	case <-time.After(time.Second):
		t.Fatal("expected cancel message after backpressure revocation")
	}

	// A second chunk after revocation does not enqueue a duplicate cancel.
	b.PushStreamChunk(slotID, false, bigChunk)
	select {
	case msg := <-sess.sendCh:
		t.Fatalf("unexpected duplicate broker message %+v", msg)
	default:
	}
}

func TestStreamDirNodeLookup(t *testing.T) {
	b := newTestStreamBridge(t, time.Now)
	defer closeTestBridge(t, b)

	slotID := "55555555555555555555555555555555"
	_, fh, errno := b.createSlot(slotID)
	if errno != 0 {
		t.Fatalf("createSlot errno=%d", errno)
	}
	rawReq := mustMarshal(t, remoteproto.GuestRequest{
		Version:    remoteproto.ProtocolVersion,
		Executable: "cat",
		Stream:     true,
	})
	if _, errno := b.writeSlot(fh, rawReq, 0); errno != 0 {
		t.Fatalf("writeSlot errno=%d", errno)
	}
	b.mu.Lock()
	b.broker = &brokerSession{sendCh: make(chan remoteproto.BridgeMessage, 8), closed: make(chan struct{})}
	b.mu.Unlock()
	if errno := b.flushSlot(fh); errno != 0 {
		t.Fatalf("flushSlot errno=%d", errno)
	}
	b.StartStreamSlot(slotID)

	dirNode := &streamDirNode{b: b}
	// NewNodeFS initializes the embedded inode for direct Lookup calls.
	_ = fs.NewNodeFS(dirNode, nil)

	ctx := context.Background()
	var out fuse.EntryOut

	if _, errno := dirNode.Lookup(ctx, "invalid.txt", &out); errno != syscall.ENOENT {
		t.Fatalf("expected ENOENT for invalid name, got %v", errno)
	}
	if _, errno := dirNode.Lookup(ctx, "ffffffffffffffffffffffffffffffff.in", &out); errno != syscall.ENOENT {
		t.Fatalf("expected ENOENT for missing slot, got %v", errno)
	}

	inInode, errno := dirNode.Lookup(ctx, slotID+".in", &out)
	if errno != 0 || inInode == nil {
		t.Fatalf("Lookup(.in) failed: inode=%v errno=%v", inInode, errno)
	}
	if out.Mode != fuse.S_IFREG|0o200 {
		t.Fatalf("Lookup(.in) mode=%o, want %o", out.Mode, fuse.S_IFREG|0o200)
	}

	outInode, errno := dirNode.Lookup(ctx, slotID+".out", &out)
	if errno != 0 || outInode == nil {
		t.Fatalf("Lookup(.out) failed: inode=%v errno=%v", outInode, errno)
	}
	if out.Mode != fuse.S_IFREG|0o400 {
		t.Fatalf("Lookup(.out) mode=%o, want %o", out.Mode, fuse.S_IFREG|0o400)
	}
}

func TestStartSubprocessEarlyExitZero(t *testing.T) {
	truePath, err := exec.LookPath("true")
	if err != nil {
		t.Skip("true binary not found in PATH")
	}
	tmp := t.TempDir()
	mntDir := filepath.Join(tmp, "mnt")
	sockPath := filepath.Join(tmp, "remote.sock")
	pidFile := filepath.Join(tmp, "remote.pid")

	_, err = StartSubprocess(truePath, mntDir, sockPath, pidFile, true)
	if err == nil || !strings.Contains(err.Error(), "remote bridge exited early with status 0") {
		t.Fatalf("expected early exit status 0 error, got %v", err)
	}
}
