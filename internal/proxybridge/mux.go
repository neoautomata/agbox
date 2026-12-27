// Package proxybridge implements the host-enforced HTTP and HTTPS proxy daemon
// and its in-memory FUSE multiplexed stream bridge (/home/agent/.agbox-proxy).
package proxybridge

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MuxHeaderBytes is the fixed 9-byte binary frame header: streamID(4) | type(1) | length(4).
	MuxHeaderBytes = 9

	// MuxMaxFramePayload bounds one binary mux frame payload before allocation.
	MuxMaxFramePayload = 64 * 1024

	// MuxStreamWindowBytes is the per-stream credit-based flow-control window.
	MuxStreamWindowBytes = 256 * 1024

	// muxWindowBatchBytes batches WINDOW credit frames to avoid sending a frame per small Read.
	muxWindowBatchBytes = MuxStreamWindowBytes / 4

	// MuxGlobalMemoryCap bounds total buffered bytes across all proxy streams in one sandbox.
	MuxGlobalMemoryCap = 32 * 1024 * 1024

	// MuxKeepaliveInterval emits a 9-byte keepalive frame on idle mux/rx reads so virtiofs never hangs.
	MuxKeepaliveInterval = time.Second
)

// Binary mux frame types.
const (
	MuxFrameOpen      uint8 = 1
	MuxFrameData      uint8 = 2
	MuxFrameWindow    uint8 = 3
	MuxFrameFin       uint8 = 4
	MuxFrameRst       uint8 = 5
	MuxFrameKeepalive uint8 = 6
)

// EncodeMuxFrame encodes one binary mux frame into a fresh byte slice.
func EncodeMuxFrame(streamID uint32, frameType uint8, payload []byte) ([]byte, error) {
	if len(payload) > MuxMaxFramePayload {
		return nil, fmt.Errorf("mux frame payload %d exceeds limit %d", len(payload), MuxMaxFramePayload)
	}
	buf := make([]byte, MuxHeaderBytes+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], streamID)
	buf[4] = frameType
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[MuxHeaderBytes:], payload)
	return buf, nil
}

// MuxSession multiplexes bidirectional streams over a pair of byte streams (tx and rx).
// Host side calls FeedTx / ReadRx and receives incoming streams via AcceptStream.
// Guest side opens streams via OpenStream and pumps frames over mux/tx and mux/rx.
type MuxSession struct {
	mu           sync.Mutex
	closed       bool
	maxStreams   int
	globalBytes  atomic.Int64
	streams      map[uint32]*MuxStream
	nextStreamID atomic.Uint32

	// Inbound tx parser state (incomplete frame across Write calls).
	txParseBuf []byte

	// Outbound rx queue of encoded frames waiting to be read by peer.
	rxCond  *sync.Cond
	rxQueue [][]byte
	rxHead  int
	rxBytes int64

	// Incoming streams opened by peer.
	acceptCh chan *MuxStream
	doneCh   chan struct{}
}

// NewMuxSession initializes a multiplexed stream session.
func NewMuxSession(maxStreams int) *MuxSession {
	if maxStreams <= 0 {
		maxStreams = 32
	}
	s := &MuxSession{
		maxStreams: maxStreams,
		streams:    make(map[uint32]*MuxStream),
		acceptCh:   make(chan *MuxStream, maxStreams),
		doneCh:     make(chan struct{}),
	}
	s.rxCond = sync.NewCond(&s.mu)
	return s
}

// Close shuts down the session and cancels all active streams.
func (s *MuxSession) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	streams := make([]*MuxStream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.streams = make(map[uint32]*MuxStream)
	s.rxQueue = nil
	s.rxHead = 0
	s.rxBytes = 0
	close(s.doneCh)
	s.rxCond.Broadcast()
	s.mu.Unlock()

	for _, st := range streams {
		st.closeLocal(true)
	}
}

// ActiveStreamCount returns the number of currently open multiplexed streams.
func (s *MuxSession) ActiveStreamCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

// AcceptStream blocks until the peer opens a new stream or the session closes.
func (s *MuxSession) AcceptStream() (*MuxStream, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.doneCh:
		return nil, io.EOF
	}
}

// OpenStream opens a new outbound multiplexed stream to the peer.
func (s *MuxSession) OpenStream() (*MuxStream, error) {
	id := s.nextStreamID.Add(1)
	if id == 0 {
		id = s.nextStreamID.Add(1)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if len(s.streams) >= s.maxStreams {
		s.mu.Unlock()
		return nil, errors.New("proxy stream limit reached")
	}
	if _, exists := s.streams[id]; exists {
		s.mu.Unlock()
		return nil, errors.New("stream id collision")
	}
	st := newMuxStream(s, id)
	s.streams[id] = st
	s.mu.Unlock()

	if err := s.enqueueFrame(id, MuxFrameOpen, nil); err != nil {
		st.closeLocal(true)
		return nil, err
	}
	return st, nil
}

// FeedTx ingests raw bytes written by the peer and dispatches complete binary frames.
// Any malformed frame resets the session to fail closed.
func (s *MuxSession) FeedTx(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	// Parse directly from data when no partial frame is buffered to avoid an extra copy.
	buf := data
	usingParseBuf := false
	if len(s.txParseBuf) > 0 {
		s.txParseBuf = append(s.txParseBuf, data...)
		buf = s.txParseBuf
		usingParseBuf = true
	}
	off := 0
	for !s.closed && len(buf)-off >= MuxHeaderBytes {
		hdr := buf[off : off+MuxHeaderBytes]
		streamID := binary.BigEndian.Uint32(hdr[0:4])
		frameType := hdr[4]
		payloadLen := binary.BigEndian.Uint32(hdr[5:9])
		if payloadLen > MuxMaxFramePayload {
			s.txParseBuf = nil
			s.mu.Unlock()
			s.Close()
			return fmt.Errorf("mux frame payload %d exceeds limit %d", payloadLen, MuxMaxFramePayload)
		}
		total := MuxHeaderBytes + int(payloadLen)
		if len(buf)-off < total {
			break
		}
		var payload []byte
		if payloadLen > 0 {
			// dispatchFrameLocked consumes payload synchronously before returning.
			payload = buf[off+MuxHeaderBytes : off+total]
		}
		off += total

		if err := s.dispatchFrameLocked(streamID, frameType, payload); err != nil {
			s.txParseBuf = nil
			s.mu.Unlock()
			s.Close()
			return err
		}
		if s.closed {
			s.txParseBuf = nil
			s.mu.Unlock()
			return net.ErrClosed
		}
	}
	if usingParseBuf {
		if off > 0 {
			if off == len(s.txParseBuf) {
				s.txParseBuf = s.txParseBuf[:0]
			} else {
				rem := copy(s.txParseBuf, s.txParseBuf[off:])
				s.txParseBuf = s.txParseBuf[:rem]
			}
		}
	} else if off < len(data) {
		s.txParseBuf = append(s.txParseBuf[:0], data[off:]...)
	}
	s.mu.Unlock()
	return nil
}

func (s *MuxSession) dispatchFrameLocked(streamID uint32, frameType uint8, payload []byte) error {
	switch frameType {
	case MuxFrameKeepalive:
		if len(payload) != 0 {
			return errors.New("keepalive frame must have empty payload")
		}
		return nil

	case MuxFrameOpen:
		if streamID == 0 || len(payload) != 0 {
			return errors.New("invalid OPEN frame")
		}
		if _, exists := s.streams[streamID]; exists {
			// Ignore RST enqueue error when the session is closed or over the memory cap.
			_ = s.enqueueFrameLocked(streamID, MuxFrameRst, nil)
			return nil
		}
		if len(s.streams) >= s.maxStreams {
			// Ignore RST enqueue error when the session is closed or over the memory cap.
			_ = s.enqueueFrameLocked(streamID, MuxFrameRst, nil)
			return nil
		}
		st := newMuxStream(s, streamID)
		s.streams[streamID] = st
		select {
		case s.acceptCh <- st:
		default:
			delete(s.streams, streamID)
			// Ignore RST enqueue error when the session is closed or over the memory cap.
			_ = s.enqueueFrameLocked(streamID, MuxFrameRst, nil)
		}
		return nil

	case MuxFrameData:
		st, ok := s.streams[streamID]
		if !ok {
			return nil
		}
		if err := st.pushReadData(payload); err != nil {
			delete(s.streams, streamID)
			st.closeLocalNoRelease(true)
			// Ignore RST enqueue error when the session is closed or over the memory cap.
			_ = s.enqueueFrameLocked(streamID, MuxFrameRst, nil)
		}
		return nil

	case MuxFrameWindow:
		if len(payload) != 4 {
			return errors.New("invalid WINDOW frame length")
		}
		delta := binary.BigEndian.Uint32(payload)
		if st, ok := s.streams[streamID]; ok {
			st.addSendWindow(int64(delta))
		}
		return nil

	case MuxFrameFin:
		if st, ok := s.streams[streamID]; ok {
			st.markPeerEOF()
		}
		return nil

	case MuxFrameRst:
		if st, ok := s.streams[streamID]; ok {
			delete(s.streams, streamID)
			st.closeLocalNoRelease(true)
		}
		return nil

	default:
		return fmt.Errorf("unknown mux frame type %d", frameType)
	}
}

func (s *MuxSession) enqueueFrame(streamID uint32, frameType uint8, payload []byte) error {
	frame, err := EncodeMuxFrame(streamID, frameType, payload)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enqueueEncodedLocked(frame)
}

func (s *MuxSession) enqueueFrameLocked(streamID uint32, frameType uint8, payload []byte) error {
	if s.closed {
		return net.ErrClosed
	}
	frame, err := EncodeMuxFrame(streamID, frameType, payload)
	if err != nil {
		return err
	}
	return s.enqueueEncodedLocked(frame)
}

func (s *MuxSession) enqueueEncodedLocked(frame []byte) error {
	if s.closed {
		return net.ErrClosed
	}
	if s.globalBytes.Add(int64(len(frame))) > MuxGlobalMemoryCap {
		s.globalBytes.Add(-int64(len(frame)))
		return errors.New("proxy global memory ceiling exceeded")
	}
	s.rxQueue = append(s.rxQueue, frame)
	s.rxBytes += int64(len(frame))
	s.rxCond.Signal()
	return nil
}

// ReadRx fills dst with queued outbound frames. If waitDur > 0 and no data arrives
// within waitDur, it emits a 9-byte KEEPALIVE frame so blocking FUSE reads never hang unmount.
// If waitDur < 0, it blocks until data arrives or the session closes without emitting keepalives.
// It returns (0, io.EOF) only when the session is closed.
func (s *MuxSession) ReadRx(dst []byte, waitDur time.Duration) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if waitDur < 0 {
		for s.rxHead >= len(s.rxQueue) && !s.closed {
			s.rxCond.Wait()
		}
	} else if s.rxHead >= len(s.rxQueue) && !s.closed && waitDur > 0 {
		timer := time.AfterFunc(waitDur, func() {
			s.mu.Lock()
			s.rxCond.Broadcast()
			s.mu.Unlock()
		})
		s.rxCond.Wait()
		timer.Stop()
	}

	if s.closed && s.rxHead >= len(s.rxQueue) {
		return 0, io.EOF
	}
	if s.rxHead >= len(s.rxQueue) {
		if len(dst) >= MuxHeaderBytes {
			// Empty keepalive payload never exceeds MuxMaxFramePayload, so encoding cannot fail.
			ka, _ := EncodeMuxFrame(0, MuxFrameKeepalive, nil)
			copy(dst, ka)
			return MuxHeaderBytes, nil
		}
		return 0, nil
	}

	written := 0
	for s.rxHead < len(s.rxQueue) && written < len(dst) {
		head := s.rxQueue[s.rxHead]
		n := copy(dst[written:], head)
		written += n
		s.rxBytes -= int64(n)
		s.globalBytes.Add(-int64(n))
		if n < len(head) {
			s.rxQueue[s.rxHead] = head[n:]
			break
		}
		s.rxQueue[s.rxHead] = nil
		s.rxHead++
	}
	if s.rxHead >= len(s.rxQueue) {
		s.rxQueue = s.rxQueue[:0]
		s.rxHead = 0
	} else if s.rxHead >= 64 && s.rxHead*2 >= len(s.rxQueue) {
		rem := copy(s.rxQueue, s.rxQueue[s.rxHead:])
		clear(s.rxQueue[rem:])
		s.rxQueue = s.rxQueue[:rem]
		s.rxHead = 0
	}
	return written, nil
}

func (s *MuxSession) releaseStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

// MuxStream implements net.Conn over one multiplexed stream ID with credit-based flow control.
type MuxStream struct {
	sess *MuxSession
	id   uint32

	mu         sync.Mutex
	readCond   *sync.Cond
	writeCond  *sync.Cond
	readBuf    []byte
	readOff    int
	pendingWin uint32
	peerEOF    bool
	localClose bool
	reset      bool
	sendWindow int64
	readDL     time.Time
	writeDL    time.Time
}

func newMuxStream(sess *MuxSession, id uint32) *MuxStream {
	st := &MuxStream{
		sess:       sess,
		id:         id,
		sendWindow: MuxStreamWindowBytes,
	}
	st.readCond = sync.NewCond(&st.mu)
	st.writeCond = sync.NewCond(&st.mu)
	return st
}

func (st *MuxStream) pushReadData(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.localClose || st.reset {
		return net.ErrClosed
	}
	unread := len(st.readBuf) - st.readOff
	if unread+len(data) > MuxStreamWindowBytes*2 {
		return errors.New("stream receive window overflow")
	}
	if st.sess.globalBytes.Add(int64(len(data))) > MuxGlobalMemoryCap {
		st.sess.globalBytes.Add(-int64(len(data)))
		return errors.New("proxy global memory ceiling exceeded")
	}
	if st.readOff > 0 && unread == 0 {
		st.readBuf = st.readBuf[:0]
		st.readOff = 0
	}
	st.readBuf = append(st.readBuf, data...)
	st.readCond.Signal()
	return nil
}

func (st *MuxStream) markPeerEOF() {
	st.mu.Lock()
	st.peerEOF = true
	st.readCond.Broadcast()
	st.mu.Unlock()
}

func (st *MuxStream) addSendWindow(delta int64) {
	st.mu.Lock()
	st.sendWindow += delta
	st.writeCond.Broadcast()
	st.mu.Unlock()
}

func (st *MuxStream) closeLocalNoRelease(isReset bool) bool {
	st.mu.Lock()
	already := st.localClose
	st.localClose = true
	if isReset {
		st.reset = true
	}
	if unread := len(st.readBuf) - st.readOff; unread > 0 {
		st.sess.globalBytes.Add(-int64(unread))
	}
	st.readBuf = nil
	st.readOff = 0
	st.readCond.Broadcast()
	st.writeCond.Broadcast()
	st.mu.Unlock()
	return already
}

func (st *MuxStream) closeLocal(isReset bool) {
	if !st.closeLocalNoRelease(isReset) {
		st.sess.releaseStream(st.id)
	}
}

// Read implements net.Conn.Read.
func (st *MuxStream) Read(p []byte) (int, error) {
	st.mu.Lock()
	for len(st.readBuf)-st.readOff == 0 && !st.peerEOF && !st.localClose && !st.reset {
		if !st.readDL.IsZero() {
			rem := time.Until(st.readDL)
			if rem <= 0 {
				st.mu.Unlock()
				return 0, timeoutErr{}
			}
			timer := time.AfterFunc(rem, func() {
				st.mu.Lock()
				st.readCond.Broadcast()
				st.mu.Unlock()
			})
			st.readCond.Wait()
			timer.Stop()
		} else {
			st.readCond.Wait()
		}
	}
	if len(st.readBuf)-st.readOff == 0 {
		reset := st.reset
		st.mu.Unlock()
		if reset {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, io.EOF
	}
	n := copy(p, st.readBuf[st.readOff:])
	st.readOff += n
	if st.readOff == len(st.readBuf) {
		st.readBuf = st.readBuf[:0]
		st.readOff = 0
	} else if st.readOff >= cap(st.readBuf)/2 {
		rem := copy(st.readBuf, st.readBuf[st.readOff:])
		st.readBuf = st.readBuf[:rem]
		st.readOff = 0
	}
	st.sess.globalBytes.Add(-int64(n))
	st.pendingWin += uint32(n)
	var winCredit uint32
	if st.pendingWin >= muxWindowBatchBytes && !st.peerEOF {
		winCredit = st.pendingWin
		st.pendingWin = 0
	}
	st.mu.Unlock()

	if winCredit > 0 {
		var win [4]byte
		binary.BigEndian.PutUint32(win[:], winCredit)
		// Ignore window update error when the session is already closed.
		_ = st.sess.enqueueFrame(st.id, MuxFrameWindow, win[:])
	}
	return n, nil
}

// Write implements net.Conn.Write with credit-based flow control.
func (st *MuxStream) Write(p []byte) (int, error) {
	total := 0
	for total < len(p) {
		st.mu.Lock()
		for st.sendWindow <= 0 && !st.localClose && !st.reset {
			if !st.writeDL.IsZero() {
				rem := time.Until(st.writeDL)
				if rem <= 0 {
					st.mu.Unlock()
					return total, timeoutErr{}
				}
				timer := time.AfterFunc(rem, func() {
					st.mu.Lock()
					st.writeCond.Broadcast()
					st.mu.Unlock()
				})
				st.writeCond.Wait()
				timer.Stop()
			} else {
				st.writeCond.Wait()
			}
		}
		if st.localClose || st.reset {
			st.mu.Unlock()
			return total, net.ErrClosed
		}
		chunk := len(p) - total
		if chunk > MuxMaxFramePayload {
			chunk = MuxMaxFramePayload
		}
		if int64(chunk) > st.sendWindow {
			chunk = int(st.sendWindow)
		}
		st.sendWindow -= int64(chunk)
		st.mu.Unlock()

		if err := st.sess.enqueueFrame(st.id, MuxFrameData, p[total:total+chunk]); err != nil {
			return total, err
		}
		total += chunk
	}
	return total, nil
}

// CloseWrite sends FIN for the write half of the stream.
func (st *MuxStream) CloseWrite() error {
	return st.sess.enqueueFrame(st.id, MuxFrameFin, nil)
}

// Close closes the stream and sends FIN to the peer.
func (st *MuxStream) Close() error {
	// Ignore FIN enqueue error when the session is already closed.
	_ = st.sess.enqueueFrame(st.id, MuxFrameFin, nil)
	st.closeLocal(false)
	return nil
}

type muxAddr struct{ id uint32 }

func (a muxAddr) Network() string { return "agbox-mux" }
func (a muxAddr) String() string  { return fmt.Sprintf("mux:%d", a.id) }

func (st *MuxStream) LocalAddr() net.Addr  { return muxAddr{id: st.id} }
func (st *MuxStream) RemoteAddr() net.Addr { return muxAddr{id: st.id} }

func (st *MuxStream) SetDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDL = t
	st.writeDL = t
	st.readCond.Broadcast()
	st.writeCond.Broadcast()
	st.mu.Unlock()
	return nil
}

func (st *MuxStream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDL = t
	st.readCond.Broadcast()
	st.mu.Unlock()
	return nil
}

func (st *MuxStream) SetWriteDeadline(t time.Time) error {
	st.mu.Lock()
	st.writeDL = t
	st.writeCond.Broadcast()
	st.mu.Unlock()
	return nil
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }
