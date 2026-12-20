package remotebridge

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agbox/internal/config"
	"agbox/internal/mounttab"
	"agbox/internal/remoteproto"
)

const (
	statusQueryMaxBytes = 4 * 1024
	statusQueryTimeout  = 2 * time.Second
	daemonStartTimeout  = 5 * time.Second
	errLogTailMaxBytes  = 4 * 1024
)

func writeStderrf(format string, args ...any) {
	// Ignore best-effort stderr write errors because the bridge daemon exits with a status code.
	_, _ = fmt.Fprintf(os.Stderr, format, args...)
}

func removeIfUnixSocket(path string) {
	if path == "" {
		return
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode()&os.ModeSocket != 0 {
		// Ignore best-effort socket removal error during cleanup.
		_ = os.Remove(path)
	}
}

func (b *Bridge) startControlSocket() error {
	sockDir := filepath.Dir(b.opts.SockPath)
	if err := config.EnsurePrivateDir(sockDir); err != nil {
		return fmt.Errorf("prepare remote socket dir: %w", err)
	}
	if info, err := os.Lstat(b.opts.SockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing non-socket path at %s", b.opts.SockPath)
		}
		if err := os.Remove(b.opts.SockPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale socket %s: %w", b.opts.SockPath, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat remote socket %s: %w", b.opts.SockPath, err)
	}
	addr, err := net.ResolveUnixAddr("unix", b.opts.SockPath)
	if err != nil {
		return fmt.Errorf("resolve remote socket %s: %w", b.opts.SockPath, err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", b.opts.SockPath, err)
	}
	if err := os.Chmod(b.opts.SockPath, 0o600); err != nil {
		// Ignore cleanup errors because chmod already failed.
		_ = ln.Close()
		removeIfUnixSocket(b.opts.SockPath)
		return fmt.Errorf("chmod %s: %w", b.opts.SockPath, err)
	}
	b.listener = ln

	b.wg.Add(1)
	go b.acceptControlLoop(ln)
	return nil
}

func (b *Bridge) closeControlSocket() {
	if b.listener != nil {
		// Ignore listener close error during shutdown.
		_ = b.listener.Close()
	}
	b.mu.Lock()
	sess := b.broker
	b.broker = nil
	b.denyAllPendingLocked()
	b.mu.Unlock()
	if sess != nil {
		sess.close()
	}
	removeIfUnixSocket(b.opts.SockPath)
}

func (b *Bridge) acceptControlLoop(ln *net.UnixListener) {
	defer b.wg.Done()
	wantUID := os.Geteuid()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			select {
			case <-b.stopCh:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		b.wg.Add(1)
		go func(c *net.UnixConn) {
			defer b.wg.Done()
			b.handleControlConn(c, wantUID)
		}(conn)
	}
}

func (b *Bridge) handleControlConn(conn *net.UnixConn, wantUID int) {
	defer func() {
		// Ignore close error because the control connection already finished.
		_ = conn.Close()
	}()
	if err := VerifyUnixSocketOwner("", conn, wantUID); err != nil {
		return
	}
	if err := conn.SetReadDeadline(time.Now().Add(statusQueryTimeout)); err != nil {
		return
	}
	typ, payload, _, err := remoteproto.ReadFrame(conn, statusQueryMaxBytes)
	if err != nil || typ != "bridge" {
		return
	}
	var msg remoteproto.BridgeMessage
	if err := remoteproto.DecodeStrict(payload, &msg); err != nil {
		return
	}

	switch msg.Op {
	case "status":
		st := b.Status()
		if err := conn.SetWriteDeadline(time.Now().Add(statusQueryTimeout)); err != nil {
			return
		}
		// Ignore status reply write error because the connection closes immediately.
		_, _ = remoteproto.WriteFrame(conn, "status", st, statusQueryMaxBytes)
		return

	case "attach":
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			return
		}
		sess := &brokerSession{
			conn:     conn,
			peer:     msg.Peer,
			remoteID: msg.RemoteID,
			policy:   msg.Policy,
			sendCh:   make(chan remoteproto.BridgeMessage, brokerSendQueueCap),
			closed:   make(chan struct{}),
		}
		b.mu.Lock()
		if b.closing {
			b.mu.Unlock()
			if err := conn.SetWriteDeadline(time.Now().Add(statusQueryTimeout)); err != nil {
				return
			}
			// Ignore error reply write failure because the bridge is closing.
			_, _ = remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
				Op:    "attach_err",
				Error: "remote bridge is closing",
			}, remoteproto.PostAuthMaxFrameBytes)
			return
		}
		if b.broker != nil {
			b.mu.Unlock()
			if err := conn.SetWriteDeadline(time.Now().Add(statusQueryTimeout)); err != nil {
				return
			}
			// Ignore error reply write failure because the rejected connection closes immediately.
			_, _ = remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
				Op:    "attach_err",
				Error: "another remote broker is already attached to this sandbox",
			}, remoteproto.PostAuthMaxFrameBytes)
			return
		}
		b.broker = sess
		sess.sendCh <- remoteproto.BridgeMessage{Op: "attach_ok"}
		b.wg.Add(1)
		go b.brokerWriterLoop(sess)
		b.mu.Unlock()

		b.serveBrokerStream(sess)
		b.detachBroker(sess)
	}
}

func (b *Bridge) brokerWriterLoop(sess *brokerSession) {
	defer b.wg.Done()
	for {
		select {
		case <-sess.closed:
			return
		case <-b.stopCh:
			sess.close()
			return
		case msg := <-sess.sendCh:
			if err := sess.conn.SetWriteDeadline(time.Now().Add(brokerWriteDeadline)); err != nil {
				b.detachBroker(sess)
				return
			}
			if _, err := remoteproto.WriteFrame(sess.conn, "bridge", msg, remoteproto.PostAuthMaxFrameBytes); err != nil {
				b.detachBroker(sess)
				return
			}
		}
	}
}

func (b *Bridge) serveBrokerStream(sess *brokerSession) {
	for {
		typ, payload, _, err := remoteproto.ReadFrame(sess.conn, remoteproto.PostAuthMaxFrameBytes)
		if err != nil {
			return
		}
		if typ != "bridge" {
			return
		}
		var msg remoteproto.BridgeMessage
		if err := remoteproto.DecodeStrict(payload, &msg); err != nil {
			return
		}
		switch msg.Op {
		case "resp":
			if msg.SlotID != "" && msg.Response != nil {
				b.CompleteSlot(msg.SlotID, *msg.Response)
			}
		case "stream_start":
			if msg.SlotID != "" {
				b.StartStreamSlot(msg.SlotID)
			}
		case "stream_stdout":
			if msg.SlotID != "" && msg.Chunk != nil {
				b.PushStreamChunk(msg.SlotID, false, *msg.Chunk)
			}
		case "stream_stderr":
			if msg.SlotID != "" && msg.Chunk != nil {
				b.PushStreamChunk(msg.SlotID, true, *msg.Chunk)
			}
		case "stream_exit":
			if msg.SlotID != "" && msg.Exit != nil {
				b.FinishStreamSlot(msg.SlotID, *msg.Exit)
			}
		case "update_status":
			b.mu.Lock()
			if b.broker == sess {
				if msg.Peer != "" {
					sess.peer = msg.Peer
				}
				if msg.RemoteID != "" {
					sess.remoteID = msg.RemoteID
				}
				sess.policy = msg.Policy
			}
			b.mu.Unlock()
		}
	}
}

func (b *Bridge) detachBroker(sess *brokerSession) {
	sess.close()
	b.mu.Lock()
	if b.broker == sess {
		b.broker = nil
		b.denyAllPendingLocked()
	}
	b.mu.Unlock()
}

// Status returns the live attachment and pending-slot state of the bridge.
func (b *Bridge) Status() remoteproto.BridgeStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	pending := 0
	for _, sl := range b.slots {
		if sl.state == slotPending && !sl.revoked {
			pending++
		}
	}
	st := remoteproto.BridgeStatus{Pending: pending}
	if b.broker != nil {
		st.Attached = true
		st.Peer = b.broker.peer
		st.RemoteID = b.broker.remoteID
		st.Policy = b.broker.policy
	}
	return st
}

// QueryStatus queries remote.sock with mutual SO_PEERCRED and returns BridgeStatus.
func QueryStatus(sockPath string) (remoteproto.BridgeStatus, error) {
	if err := VerifyUnixSocketOwner(sockPath, nil, os.Geteuid()); err != nil {
		return remoteproto.BridgeStatus{}, err
	}
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		return remoteproto.BridgeStatus{}, err
	}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return remoteproto.BridgeStatus{}, err
	}
	defer func() {
		// Ignore close error because the status query already finished.
		_ = conn.Close()
	}()
	if err := VerifyUnixSocketOwner("", conn, os.Geteuid()); err != nil {
		return remoteproto.BridgeStatus{}, err
	}
	if err := conn.SetDeadline(time.Now().Add(statusQueryTimeout)); err != nil {
		return remoteproto.BridgeStatus{}, err
	}
	if _, err := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{Op: "status"}, statusQueryMaxBytes); err != nil {
		return remoteproto.BridgeStatus{}, err
	}
	typ, payload, _, err := remoteproto.ReadFrame(conn, statusQueryMaxBytes)
	if err != nil {
		return remoteproto.BridgeStatus{}, err
	}
	if typ != "status" {
		return remoteproto.BridgeStatus{}, fmt.Errorf("unexpected bridge status frame %q", typ)
	}
	var st remoteproto.BridgeStatus
	if err := remoteproto.DecodeStrict(payload, &st); err != nil {
		return remoteproto.BridgeStatus{}, err
	}
	return st, nil
}

func closeConnOnError(conn *net.UnixConn) {
	// Ignore close error because the attach error takes precedence.
	_ = conn.Close()
}

// DialAttach connects exclusively to remote.sock as the active host broker.
func DialAttach(sockPath, peer, remoteID, policy string) (*net.UnixConn, error) {
	if err := VerifyUnixSocketOwner(sockPath, nil, os.Geteuid()); err != nil {
		return nil, err
	}
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return nil, err
	}
	if err := VerifyUnixSocketOwner("", conn, os.Geteuid()); err != nil {
		closeConnOnError(conn)
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(statusQueryTimeout)); err != nil {
		closeConnOnError(conn)
		return nil, err
	}
	if _, err := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
		Op:       "attach",
		Peer:     peer,
		RemoteID: remoteID,
		Policy:   policy,
	}, statusQueryMaxBytes); err != nil {
		closeConnOnError(conn)
		return nil, err
	}
	typ, payload, _, err := remoteproto.ReadFrame(conn, statusQueryMaxBytes)
	if err != nil {
		closeConnOnError(conn)
		return nil, err
	}
	if typ != "bridge" {
		closeConnOnError(conn)
		return nil, fmt.Errorf("unexpected bridge attach reply %q", typ)
	}
	var reply remoteproto.BridgeMessage
	if err := remoteproto.DecodeStrict(payload, &reply); err != nil {
		closeConnOnError(conn)
		return nil, err
	}
	if reply.Op == "attach_err" {
		closeConnOnError(conn)
		return nil, errors.New(reply.Error)
	}
	if reply.Op != "attach_ok" {
		closeConnOnError(conn)
		return nil, fmt.Errorf("unexpected bridge attach status %q", reply.Op)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		closeConnOnError(conn)
		return nil, err
	}
	return conn, nil
}

// StartSubprocess starts `agbox __filter -bridge -mnt <mntDir> -sock <sockPath>` in the background.
// The parent writes pidFile and waits for both the mountpoint and remote.sock to become ready.
func StartSubprocess(exePath, mntDir, sockPath, pidFile string, dieWithParent bool) (int, error) {
	if exePath == "" || mntDir == "" || sockPath == "" || pidFile == "" {
		return 0, errors.New("bridge subprocess requires exePath, mntDir, sockPath, and pidFile")
	}
	if err := config.EnsurePrivateDir(mntDir); err != nil {
		return 0, err
	}
	errLogPath := strings.TrimSuffix(pidFile, ".pid") + ".err"
	errFile, err := os.OpenFile(errLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return 0, fmt.Errorf("open bridge error log %s: %w", errLogPath, err)
	}

	args := []string{
		"__filter",
		"-bridge",
		"-mnt", mntDir,
		"-sock", sockPath,
	}
	cmd := exec.Command(exePath, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = errFile
	sysAttr := &syscall.SysProcAttr{}
	if dieWithParent {
		sysAttr.Pdeathsig = syscall.SIGTERM
	} else {
		sysAttr.Setsid = true
	}
	cmd.SysProcAttr = sysAttr

	if err := cmd.Start(); err != nil {
		// Ignore close error because daemon startup already failed.
		_ = errFile.Close()
		return 0, fmt.Errorf("start remote bridge daemon: %w", err)
	}
	// Ignore parent close error because the child inherited the error log FD.
	_ = errFile.Close()

	type waitResult struct {
		err error
	}
	pid := cmd.Process.Pid
	exitCh := make(chan waitResult, 1)
	go func() {
		exitCh <- waitResult{err: cmd.Wait()}
	}()

	cleanupFailedStart := func(alreadyExited bool) {
		if !alreadyExited {
			select {
			case <-exitCh:
				// Ignore child exit status because startup already failed.
				alreadyExited = true
			default:
			}
		}
		if !alreadyExited {
			// Ignore SIGTERM error because the child may have exited concurrently.
			_ = syscall.Kill(pid, syscall.SIGTERM)
			select {
			case <-exitCh:
				// Ignore child exit status during failed-start cleanup.
			case <-time.After(500 * time.Millisecond):
				// Ignore SIGKILL error because the child may have exited concurrently.
				_ = syscall.Kill(pid, syscall.SIGKILL)
				select {
				case <-exitCh:
					// Ignore child exit status during failed-start cleanup.
				case <-time.After(500 * time.Millisecond):
				}
			}
		}
		// Ignore best-effort PID file removal error during failed-start cleanup.
		_ = os.Remove(pidFile)
		removeIfUnixSocket(sockPath)
		if mounted, err := mounttab.IsPathMounted(mntDir); mounted || err != nil {
			ctl := mounttab.OSController{}
			if ctl.Unmount(mntDir, false) != nil {
				// Ignore lazy unmount error because cleanup already tried normal unmount.
				_ = ctl.Unmount(mntDir, true)
			}
		}
	}

	if err := writePrivateFileNoFollow(pidFile, []byte(strconv.Itoa(pid)+"\n")); err != nil {
		cleanupFailedStart(false)
		return 0, fmt.Errorf("write bridge pid file %s: %w", pidFile, err)
	}

	deadline := time.Now().Add(daemonStartTimeout)
	pollInterval := 5 * time.Millisecond
	for time.Now().Before(deadline) {
		select {
		case res := <-exitCh:
			detail := readTailFile(errLogPath)
			cleanupFailedStart(true)
			if detail != "" {
				return 0, fmt.Errorf("remote bridge exited early: %s", detail)
			}
			if res.err == nil {
				return 0, errors.New("remote bridge exited early with status 0")
			}
			return 0, fmt.Errorf("remote bridge exited early: %v", res.err)
		default:
		}
		mounted, mErr := mounttab.IsPathMounted(mntDir)
		if mErr == nil && mounted {
			if _, sErr := QueryStatus(sockPath); sErr == nil {
				return pid, nil
			}
		}
		time.Sleep(pollInterval)
		if pollInterval < 25*time.Millisecond {
			pollInterval = min(pollInterval*2, 25*time.Millisecond)
		}
	}

	cleanupFailedStart(false)
	detail := readTailFile(errLogPath)
	if detail != "" {
		return 0, fmt.Errorf("remote bridge did not become ready at %s (%s)", mntDir, detail)
	}
	return 0, fmt.Errorf("remote bridge did not become ready at %s", mntDir)
}

func writePrivateFileNoFollow(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	return cErr
}

func readTailFile(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ""
	}
	defer func() {
		// Ignore close error on read-only bridge error log file.
		_ = f.Close()
	}()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	size := info.Size()
	if size > errLogTailMaxBytes {
		if _, err := f.Seek(size-errLogTailMaxBytes, io.SeekStart); err != nil {
			return ""
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, errLogTailMaxBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// RunMain runs the background FUSE bridge process for `agbox __filter -bridge ...`.
func RunMain(args []string) int {
	fsFlags := flag.NewFlagSet("agbox __filter -bridge", flag.ContinueOnError)
	bridgeMode := fsFlags.Bool("bridge", false, "run remote command FUSE bridge")
	mntDir := fsFlags.String("mnt", "", "FUSE mount directory")
	sockPath := fsFlags.String("sock", "", "Unix control socket path")
	guestUID := fsFlags.Uint("guest-uid", config.GuestUID, "mapped guest UID")
	guestGID := fsFlags.Uint("guest-gid", config.GuestGID, "mapped guest GID")
	if err := fsFlags.Parse(args); err != nil {
		writeStderrf("parse bridge flags: %v\n", err)
		return 2
	}
	if !*bridgeMode || *mntDir == "" || *sockPath == "" || fsFlags.NArg() != 0 {
		writeStderrf("usage: agbox __filter -bridge -mnt <dir> -sock <path>\n")
		return 2
	}
	if uint64(*guestUID) > math.MaxUint32 || uint64(*guestGID) > math.MaxUint32 {
		writeStderrf("guest UID and GID must fit in uint32\n")
		return 2
	}

	b, err := New(Options{
		MountDir:         *mntDir,
		SockPath:         *sockPath,
		GuestUID:         uint32(*guestUID),
		GuestGID:         uint32(*guestGID),
		RequireStaticELF: true,
	})
	if err != nil {
		writeStderrf("%v\n", err)
		return 1
	}
	if err := b.Mount(); err != nil {
		// Ignore cleanup close error because mount already failed.
		_ = b.Close()
		writeStderrf("%v\n", err)
		return 1
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-sigCh:
			// Ignore close error during signal shutdown.
			_ = b.Close()
		case <-done:
		}
	}()

	b.Wait()
	// Ignore final close error because the FUSE server already exited.
	_ = b.Close()
	return 0
}
