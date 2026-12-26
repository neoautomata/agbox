package remotebridge

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"syscall"
	"time"

	"agbox/internal/remoteproto"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

const (
	// StreamFrameHeaderBytes is the 5-byte binary frame header: type(1) | length(4).
	StreamFrameHeaderBytes = 5

	// StreamFrameStdout carries raw stdout bytes from host to guest.
	StreamFrameStdout uint8 = 1

	// StreamFrameStderr carries raw stderr bytes from host to guest.
	StreamFrameStderr uint8 = 2

	// StreamFrameExit carries JSON ExecExitPayload from host to guest.
	StreamFrameExit uint8 = 3

	// StreamFrameKeepalive keeps FUSE reads bounded to 250ms so virtiofs never hangs on unmount.
	StreamFrameKeepalive uint8 = 4

	streamKeepaliveInterval      = 250 * time.Millisecond
	streamOutBackpressureTimeout = 10 * time.Second
	streamOutQueueCapBytes       = 512 * 1024
	streamVirtualSize            = 1 << 30
)

// EncodeStreamFrame encodes one host-to-guest streaming frame.
func EncodeStreamFrame(frameType uint8, payload []byte) []byte {
	buf := make([]byte, StreamFrameHeaderBytes+len(payload))
	buf[0] = frameType
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(payload)))
	copy(buf[StreamFrameHeaderBytes:], payload)
	return buf
}

// ReadStreamFrame reads one binary frame from stream/<slotID>.out, skipping keepalive frames.
func ReadStreamFrame(r io.Reader) (uint8, []byte, error) {
	var hdr [StreamFrameHeaderBytes]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return 0, nil, err
		}
		ft := hdr[0]
		n := binary.BigEndian.Uint32(hdr[1:5])
		if n > remoteproto.MaxStreamChunkBytes*2 {
			return 0, nil, fmt.Errorf("stream frame size %d exceeds cap", n)
		}
		var payload []byte
		if n > 0 {
			payload = make([]byte, n)
			if _, err := io.ReadFull(r, payload); err != nil {
				return 0, nil, err
			}
		}
		if ft == StreamFrameKeepalive {
			continue
		}
		return ft, payload, nil
	}
}

type slotStream struct {
	mu             sync.Mutex
	cond           *sync.Cond
	inOpen         bool
	outOpen        bool
	inSeq          uint64
	inBytes        int64
	outQueue       [][]byte
	outBytes       int64
	eof            bool
	revoked        bool
	outWaitTimeout time.Duration
}

func newSlotStream() *slotStream {
	ss := &slotStream{
		outWaitTimeout: streamOutBackpressureTimeout,
	}
	ss.cond = sync.NewCond(&ss.mu)
	return ss
}

func (ss *slotStream) enqueueOut(frame []byte) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if !ss.revoked && !ss.eof && ss.outBytes > 0 && ss.outBytes+int64(len(frame)) > streamOutQueueCapBytes {
		waitTimeout := ss.outWaitTimeout
		if waitTimeout <= 0 {
			waitTimeout = streamOutBackpressureTimeout
		}
		timedOut := false
		timer := time.AfterFunc(waitTimeout, func() {
			ss.mu.Lock()
			timedOut = true
			ss.cond.Broadcast()
			ss.mu.Unlock()
		})
		for !ss.revoked && !ss.eof && !timedOut && ss.outBytes > 0 && ss.outBytes+int64(len(frame)) > streamOutQueueCapBytes {
			ss.cond.Wait()
		}
		timer.Stop()
		if timedOut && !ss.revoked && !ss.eof && ss.outBytes > 0 && ss.outBytes+int64(len(frame)) > streamOutQueueCapBytes {
			ss.revoked = true
			ss.eof = true
			ss.outQueue = nil
			ss.outBytes = 0
			ss.cond.Broadcast()
			return false
		}
	}
	if ss.revoked || ss.eof {
		return false
	}
	ss.outQueue = append(ss.outQueue, frame)
	ss.outBytes += int64(len(frame))
	ss.cond.Broadcast()
	return true
}

func (ss *slotStream) finishWithExit(exitPayload remoteproto.ExecExitPayload) {
	raw, err := json.Marshal(exitPayload)
	if err != nil {
		raw = []byte(`{"status":"denied","exit_code":126}`)
	}
	frame := EncodeStreamFrame(StreamFrameExit, raw)
	ss.mu.Lock()
	if !ss.eof {
		ss.outQueue = append(ss.outQueue, frame)
		ss.outBytes += int64(len(frame))
		ss.eof = true
		ss.cond.Broadcast()
	}
	ss.mu.Unlock()
}

func (ss *slotStream) revoke() {
	ss.mu.Lock()
	ss.revoked = true
	ss.eof = true
	ss.outQueue = nil
	ss.outBytes = 0
	ss.cond.Broadcast()
	ss.mu.Unlock()
}

func (ss *slotStream) readOut(dest []byte) (int, error) {
	if len(dest) == 0 {
		return 0, nil
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if len(ss.outQueue) == 0 && !ss.eof && !ss.revoked {
		timer := time.AfterFunc(streamKeepaliveInterval, func() {
			ss.mu.Lock()
			ss.cond.Broadcast()
			ss.mu.Unlock()
		})
		ss.cond.Wait()
		timer.Stop()
	}
	if ss.revoked && len(ss.outQueue) == 0 {
		return 0, syscall.ESTALE
	}
	if len(ss.outQueue) == 0 {
		if ss.eof {
			return 0, io.EOF
		}
		if len(dest) >= StreamFrameHeaderBytes {
			ka := EncodeStreamFrame(StreamFrameKeepalive, nil)
			copy(dest, ka)
			return StreamFrameHeaderBytes, nil
		}
		return 0, nil
	}
	written := 0
	for len(ss.outQueue) > 0 && written < len(dest) {
		head := ss.outQueue[0]
		n := copy(dest[written:], head)
		written += n
		ss.outBytes -= int64(n)
		if n < len(head) {
			ss.outQueue[0] = head[n:]
			break
		}
		ss.outQueue[0] = nil
		ss.outQueue = ss.outQueue[1:]
	}
	if len(ss.outQueue) == 0 {
		ss.outQueue = ss.outQueue[:0]
	}
	if written > 0 {
		ss.cond.Broadcast()
	}
	return written, nil
}

// StartStreamSlot transitions a pending slot into active streaming mode.
func (b *Bridge) StartStreamSlot(slotID string) {
	if !isValidSlotID(slotID) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	sl, ok := b.slots[slotID]
	if !ok || sl.revoked || sl.state != slotPending {
		return
	}
	sl.state = slotStreaming
	sl.stream = newSlotStream()
	sl.streamInIno = b.nextIno.Add(1)
	sl.streamOutIno = b.nextIno.Add(1)
	b.bumpDirMtimesLocked()
}

// PushStreamChunk delivers a stdout or stderr chunk to an active streaming slot.
func (b *Bridge) PushStreamChunk(slotID string, isStderr bool, chunk remoteproto.StreamChunkPayload) {
	b.mu.Lock()
	sl, ok := b.slots[slotID]
	if !ok || sl.revoked || sl.state != slotStreaming || sl.stream == nil {
		b.mu.Unlock()
		return
	}
	ss := sl.stream
	b.mu.Unlock()

	raw, err := base64.StdEncoding.DecodeString(chunk.DataB64)
	if err != nil || len(raw) == 0 {
		return
	}
	ft := StreamFrameStdout
	if isStderr {
		ft = StreamFrameStderr
	}
	if !ss.enqueueOut(EncodeStreamFrame(ft, raw)) {
		var stalled *brokerSession
		b.mu.Lock()
		if cur, ok := b.slots[slotID]; ok && cur == sl && cur.doneAt.IsZero() {
			cur.doneAt = b.opts.Now()
			if b.broker != nil {
				// Enqueue cancel while holding b.mu so the remote command stops immediately.
				if !b.broker.enqueue(remoteproto.BridgeMessage{
					Op:     "cancel",
					SlotID: slotID,
				}) {
					stalled = b.broker
					b.broker = nil
					b.denyAllPendingLocked()
				}
			}
		}
		b.mu.Unlock()
		if stalled != nil {
			stalled.close()
		}
	}
}

// FinishStreamSlot delivers the final ExecExitPayload to an active streaming slot.
func (b *Bridge) FinishStreamSlot(slotID string, exitPayload remoteproto.ExecExitPayload) {
	b.mu.Lock()
	sl, ok := b.slots[slotID]
	if !ok || sl.revoked || sl.state != slotStreaming || sl.stream == nil {
		b.mu.Unlock()
		return
	}
	ss := sl.stream
	sl.doneAt = b.opts.Now()
	b.mu.Unlock()

	ss.finishWithExit(exitPayload)
}

// --- FUSE stream/ directory and file nodes ---

type streamDirNode struct {
	fs.Inode
	b *Bridge
}

var _ = (fs.NodeGetattrer)((*streamDirNode)(nil))
var _ = (fs.NodeReaddirer)((*streamDirNode)(nil))
var _ = (fs.NodeLookuper)((*streamDirNode)(nil))

func (n *streamDirNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	n.b.mu.Lock()
	mt := n.b.doneMtime
	n.b.mu.Unlock()
	out.Mode = fuse.S_IFDIR | 0o500
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	out.Nlink = 2
	out.SetTimes(nil, &mt, &mt)
	out.SetTimeout(0)
	return 0
}

func (n *streamDirNode) Readdir(_ context.Context) (fs.DirStream, syscall.Errno) {
	n.b.mu.Lock()
	entries := make([]fuse.DirEntry, 0, len(n.b.slots)*2)
	for id, sl := range n.b.slots {
		if sl.state == slotStreaming && !sl.revoked && sl.stream != nil {
			entries = append(entries,
				fuse.DirEntry{Name: id + ".in", Mode: fuse.S_IFREG, Ino: sl.streamInIno},
				fuse.DirEntry{Name: id + ".out", Mode: fuse.S_IFREG, Ino: sl.streamOutIno},
			)
		}
	}
	n.b.mu.Unlock()
	return fs.NewListDirStream(entries), 0
}

func parseStreamNodeName(name string) (slotID string, isIn bool, ok bool) {
	if strings.HasSuffix(name, ".in") {
		id := strings.TrimSuffix(name, ".in")
		return id, true, isValidSlotID(id)
	}
	if strings.HasSuffix(name, ".out") {
		id := strings.TrimSuffix(name, ".out")
		return id, false, isValidSlotID(id)
	}
	return "", false, false
}

func (n *streamDirNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	slotID, isIn, ok := parseStreamNodeName(name)
	if !ok {
		out.SetEntryTimeout(0)
		return nil, syscall.ENOENT
	}
	n.b.mu.Lock()
	sl, exists := n.b.slots[slotID]
	if !exists || sl.revoked || sl.state != slotStreaming || sl.stream == nil {
		n.b.mu.Unlock()
		out.SetEntryTimeout(0)
		return nil, syscall.ENOENT
	}
	ino := sl.streamOutIno
	mode := uint32(0o400)
	if isIn {
		ino = sl.streamInIno
		mode = 0o200
	}
	n.b.mu.Unlock()

	child := &streamFileNode{b: n.b, slotID: slotID, isIn: isIn}
	out.Mode = fuse.S_IFREG | mode
	out.Size = streamVirtualSize
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	out.SetEntryTimeout(0)
	out.SetAttrTimeout(0)
	return n.NewInode(ctx, child, fs.StableAttr{Mode: fuse.S_IFREG, Ino: ino}), 0
}

type streamFileNode struct {
	fs.Inode
	b      *Bridge
	slotID string
	isIn   bool
}

func (n *streamFileNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	if n.isIn {
		out.Mode = fuse.S_IFREG | 0o200
	} else {
		out.Mode = fuse.S_IFREG | 0o400
	}
	out.Size = streamVirtualSize
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	out.Nlink = 1
	out.SetTimeout(0)
	return 0
}

func (n *streamFileNode) Setattr(_ context.Context, _ fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	if _, ok := in.GetUID(); ok {
		return syscall.EPERM
	}
	if _, ok := in.GetGID(); ok {
		return syscall.EPERM
	}
	if mode, ok := in.GetMode(); ok && mode&(syscall.S_ISUID|syscall.S_ISGID) != 0 {
		return syscall.EPERM
	}
	return n.Getattr(context.Background(), nil, out)
}

func (n *streamFileNode) Open(_ context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	n.b.mu.Lock()
	sl, ok := n.b.slots[n.slotID]
	if !ok || sl.revoked || sl.state != slotStreaming || sl.stream == nil {
		n.b.mu.Unlock()
		return nil, 0, syscall.ESTALE
	}
	ss := sl.stream
	n.b.mu.Unlock()

	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.revoked {
		return nil, 0, syscall.ESTALE
	}
	if n.isIn {
		if flags&syscall.O_ACCMODE != syscall.O_WRONLY {
			return nil, 0, syscall.EACCES
		}
		if ss.inOpen {
			return nil, 0, syscall.EBUSY
		}
		ss.inOpen = true
		return &streamFileHandle{b: n.b, slotID: n.slotID, ss: ss, isIn: true}, fuse.FOPEN_DIRECT_IO, 0
	}
	if flags&syscall.O_ACCMODE != syscall.O_RDONLY {
		return nil, 0, syscall.EACCES
	}
	if ss.outOpen {
		return nil, 0, syscall.EBUSY
	}
	ss.outOpen = true
	return &streamFileHandle{b: n.b, slotID: n.slotID, ss: ss, isIn: false}, fuse.FOPEN_DIRECT_IO, 0
}

type streamFileHandle struct {
	b      *Bridge
	slotID string
	ss     *slotStream
	isIn   bool
}

func (h *streamFileHandle) Write(ctx context.Context, data []byte, _ int64) (uint32, syscall.Errno) {
	if !h.isIn {
		return 0, syscall.EBADF
	}
	if len(data) == 0 {
		return 0, 0
	}
	h.ss.mu.Lock()
	if h.ss.revoked {
		h.ss.mu.Unlock()
		return 0, syscall.ESTALE
	}
	if h.ss.inBytes+int64(len(data)) > remoteproto.MaxStreamBytesLimit {
		h.ss.mu.Unlock()
		return 0, syscall.EFBIG
	}
	chunkCount := uint64((len(data) + remoteproto.MaxStreamChunkBytes - 1) / remoteproto.MaxStreamChunkBytes)
	h.ss.inBytes += int64(len(data))
	firstSeq := h.ss.inSeq + 1
	h.ss.inSeq += chunkCount
	h.ss.mu.Unlock()

	// Split into <= MaxStreamChunkBytes chunks with unique monotonic sequence numbers.
	off := 0
	seq := firstSeq
	for off < len(data) {
		end := off + remoteproto.MaxStreamChunkBytes
		if end > len(data) {
			end = len(data)
		}
		chunk := &remoteproto.StreamChunkPayload{
			ReqID:   h.slotID,
			Seq:     seq,
			DataB64: base64.StdEncoding.EncodeToString(data[off:end]),
		}
		seq++
		h.b.mu.Lock()
		sess := h.b.broker
		h.b.mu.Unlock()
		ok := sess != nil && sess.enqueueBlocking(ctx, h.b.stopCh, remoteproto.BridgeMessage{
			Op:     "stream_stdin",
			SlotID: h.slotID,
			Chunk:  chunk,
		})
		if !ok {
			return uint32(off), syscall.EPIPE
		}
		off = end
	}
	return uint32(len(data)), 0
}

func (h *streamFileHandle) Read(_ context.Context, dest []byte, _ int64) (fuse.ReadResult, syscall.Errno) {
	if h.isIn {
		return nil, syscall.EBADF
	}
	n, err := h.ss.readOut(dest)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return fuse.ReadResultData(nil), 0
		}
		if errno, ok := err.(syscall.Errno); ok {
			return nil, errno
		}
		return nil, syscall.EIO
	}
	return fuse.ReadResultData(dest[:n]), 0
}

func (h *streamFileHandle) Release(ctx context.Context) syscall.Errno {
	h.ss.mu.Lock()
	if h.isIn {
		h.ss.inOpen = false
		h.ss.inSeq++
		seq := h.ss.inSeq
		revoked := h.ss.revoked
		h.ss.mu.Unlock()
		if !revoked {
			h.b.mu.Lock()
			sess := h.b.broker
			h.b.mu.Unlock()
			if sess != nil {
				eofCtx, cancel := context.WithTimeout(ctx, brokerWriteDeadline)
				_ = sess.enqueueBlocking(eofCtx, h.b.stopCh, remoteproto.BridgeMessage{
					Op:     "stream_stdin",
					SlotID: h.slotID,
					Chunk: &remoteproto.StreamChunkPayload{
						ReqID: h.slotID,
						Seq:   seq,
						EOF:   true,
					},
				})
				cancel()
			}
		}
		return 0
	}
	h.ss.outOpen = false
	h.ss.mu.Unlock()
	return 0
}
