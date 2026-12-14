package remotebroker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"agbox/internal/config"
	"agbox/internal/proxybridge"
	"agbox/internal/proxypolicy"
	"agbox/internal/remotebridge"
	"agbox/internal/remotepolicy"
	"agbox/internal/remoteproto"
	"agbox/internal/termcolor"

	"golang.org/x/sys/unix"
)

// SandboxCandidate describes one running sandbox with a remote.sock and/or proxy.sock bridge.
type SandboxCandidate struct {
	Name           string
	SockPath       string
	ProxySockPath  string
	Ephemeral      bool
	NoRemote       bool
	HasBridge      bool
	HasProxyBridge bool
	IsRunning      bool
}

// Config configures the host interactive broker (agbox review / agbox remote connect).
type Config struct {
	RemoteAddr          string
	SandboxName         string
	DataDir             string
	PolicyPath          string
	NoPolicy            bool
	NoProxy             bool
	NoRemote            bool
	OutputReview        bool
	ResponseReview      bool
	ExtraRedactPatterns []string
	MaxOutputBytes      int
	AskTimeout          time.Duration
	AuditLogPath        string
	AllowRoot           bool

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
	IsTTY  func() bool

	// Test hooks.
	ListSandboxes        func() ([]SandboxCandidate, error)
	PromptConfirmPairing func(ctx context.Context, peerAddr string, hello remoteproto.HelloPayload, sas string) (bool, error)
	EditBytes            func(ctx context.Context, prefix string, content []byte) ([]byte, error)
	ViewText             func(ctx context.Context, text string)
}

type queuedRequest struct {
	slotID   string
	sandbox  string
	req      remoteproto.GuestRequest
	canceled atomic.Bool
}

type lineReadResult struct {
	line string
	err  error
}

type switchRequest struct {
	name string
	seq  uint64
}

type editRequestPayload struct {
	Executable     string   `json:"executable"`
	Args           []string `json:"args"`
	CWD            string   `json:"cwd"`
	ExecTimeoutSec int      `json:"exec_timeout_sec"`
	MaxOutputBytes int      `json:"max_output_bytes"`
	OutputReview   bool     `json:"output_review"`
}

// Broker pairs with a remote daemon and attaches to a sandbox remote.sock.
// It evaluates policy and runs Phase 1 and Phase 2 review in one TTY actor.
type Broker struct {
	cfg            Config
	id             remoteproto.EphemeralIdentity
	reloader       *remotepolicy.Reloader
	audit          *AuditLogger
	cliRedactRules []*regexp.Regexp

	// Remote TLS link state.
	remoteMu     sync.Mutex
	remoteAddr   string
	noRemote     bool
	remoteConn   *tls.Conn
	remoteCancel context.CancelFunc
	remoteHello  remoteproto.HelloPayload
	pinnedSrvFP  [32]byte
	sessionID    [32]byte
	connSeq      uint64
	paired       bool
	remoteWrite  sync.Mutex
	respMu       sync.Mutex
	respWaiters  map[string]chan remoteproto.ExecResponse
	reqCounter   atomic.Uint64

	// Sandbox bridge attachment state.
	sbMu          sync.Mutex
	activeSB      string
	activeSBEph   bool
	bridgeConn    *net.UnixConn
	bridgeWrite   sync.Mutex
	proxyConn     *net.UnixConn
	proxyWrite    sync.Mutex
	activeProxySB string
	proxyStatus   remoteproto.ProxyStatus
	targetSB      string
	pinnedTarget  bool
	needSBSelect  bool
	switchSeq     uint64
	switchReqCh   chan switchRequest

	// Single-owner TTY actor state.
	queueMu        sync.Mutex
	queue          []*queuedRequest
	proxyQueue     []*proxyQueueItem
	activeItem     *queuedRequest
	activeExecID   string
	activeExecCnl  context.CancelFunc
	sessionGrants  []remotepolicy.SessionGrant
	proxySessions  []proxypolicy.SessionRule
	outputReview   bool
	responseReview bool

	// Active streaming remote command state.
	streamMu     sync.Mutex
	activeStream *activeStreamJob

	wakeR          int
	wakeW          int
	wakeMu         sync.Mutex
	lineReaderOnce sync.Once
	lineReaderCh   chan lineReadResult
	sigCh          chan os.Signal
	sigPaused      atomic.Bool
	logMu          sync.Mutex
	logBuf         []string
	palette        termcolor.Palette
}

func (b *Broker) out(args ...any) {
	// Ignore terminal stdout write error so UI output never aborts the broker.
	_, _ = fmt.Fprint(b.cfg.Stdout, args...)
}

func (b *Broker) outf(format string, args ...any) {
	// Ignore terminal stdout write error so UI output never aborts the broker.
	_, _ = fmt.Fprintf(b.cfg.Stdout, format, args...)
}

func (b *Broker) outln(args ...any) {
	// Ignore terminal stdout write error so UI output never aborts the broker.
	_, _ = fmt.Fprintln(b.cfg.Stdout, args...)
}

func (b *Broker) errf(format string, args ...any) {
	// Ignore terminal stderr write error so diagnostic output never aborts the broker.
	_, _ = fmt.Fprintf(b.cfg.Stderr, format, args...)
}

func (b *Broker) errln(args ...any) {
	// Ignore terminal stderr write error so diagnostic output never aborts the broker.
	_, _ = fmt.Fprintln(b.cfg.Stderr, args...)
}

func (b *Broker) logAudit(entry AuditEntry) {
	if err := b.audit.Log(entry); err != nil {
		b.errf("[agbox-remote] WARN: failed to write audit log entry: %v\n", err)
	}
}

// New checks policy and flags before dialing the remote daemon.
func New(cfg Config) (*Broker, error) {
	cfg.RemoteAddr = strings.TrimSpace(cfg.RemoteAddr)
	if cfg.RemoteAddr == "" {
		if cfg.NoProxy {
			return nil, errors.New("remote address <HOST:PORT> must not be empty")
		}
	} else {
		if _, _, err := net.SplitHostPort(cfg.RemoteAddr); err != nil {
			return nil, fmt.Errorf("invalid remote address %q (expected HOST:PORT): %w", cfg.RemoteAddr, err)
		}
	}
	if cfg.MaxOutputBytes > remoteproto.MaxOutputBytes {
		return nil, fmt.Errorf("--max-output %d exceeds hard limit %d bytes", cfg.MaxOutputBytes, remoteproto.MaxOutputBytes)
	}
	if cfg.Stdin == nil {
		cfg.Stdin = os.Stdin
	}
	if cfg.Stdout == nil {
		cfg.Stdout = os.Stdout
	}
	if cfg.Stderr == nil {
		cfg.Stderr = os.Stderr
	}
	if cfg.Getenv == nil {
		cfg.Getenv = os.Getenv
	}
	baseRedactor, err := remoteproto.NewRedactor(true, cfg.ExtraRedactPatterns)
	if err != nil {
		return nil, fmt.Errorf("invalid --redact-pattern: %w", err)
	}
	cliRedactRules := make([]*regexp.Regexp, 0, len(cfg.ExtraRedactPatterns))
	for _, pat := range cfg.ExtraRedactPatterns {
		re, cErr := regexp.Compile(pat)
		if cErr != nil {
			return nil, fmt.Errorf("invalid --redact-pattern: %w", cErr)
		}
		cliRedactRules = append(cliRedactRules, re)
	}

	// Resolve default policy path ($DATA_DIR/policy.json or $DATA_DIR/remote-policy.json) when omitted.
	policyPath := cfg.PolicyPath
	if policyPath == "" && !cfg.NoPolicy && cfg.DataDir != "" {
		unifiedPath := filepath.Join(cfg.DataDir, "policy.json")
		defPath := filepath.Join(cfg.DataDir, "remote-policy.json")
		if _, err := os.Lstat(unifiedPath); err == nil {
			policyPath = unifiedPath
		} else if _, err := os.Lstat(defPath); err == nil {
			policyPath = defPath
		}
	}
	reloader, warnings, err := remotepolicy.NewReloader(policyPath, cfg.AllowRoot)
	if err != nil {
		return nil, fmt.Errorf("load policy: %w", err)
	}
	for _, w := range warnings {
		// Ignore terminal stderr write error for startup policy warnings.
		_, _ = fmt.Fprintf(cfg.Stderr, "[agbox-remote] WARN: %s\n", w)
	}

	auditPath := cfg.AuditLogPath
	if auditPath == "" && cfg.DataDir != "" {
		if err := config.EnsurePrivateDir(cfg.DataDir); err != nil {
			return nil, fmt.Errorf("prepare data dir: %w", err)
		}
		auditPath = filepath.Join(cfg.DataDir, "remote-audit.jsonl")
	}
	audit, err := NewAuditLogger(auditPath, baseRedactor)
	if err != nil {
		return nil, err
	}

	id, err := remoteproto.GenerateEphemeralIdentity("agbox-remote-broker")
	if err != nil {
		return nil, err
	}

	targetSB := normalizeSandboxTarget(cfg.SandboxName)
	b := &Broker{
		cfg:            cfg,
		id:             id,
		reloader:       reloader,
		audit:          audit,
		cliRedactRules: cliRedactRules,
		remoteAddr:     cfg.RemoteAddr,
		noRemote:       cfg.NoRemote || cfg.RemoteAddr == "",
		respWaiters:    make(map[string]chan remoteproto.ExecResponse),
		switchReqCh:    make(chan switchRequest, 1),
		outputReview:   cfg.OutputReview,
		responseReview: cfg.ResponseReview || cfg.OutputReview,
		targetSB:       targetSB,
		pinnedTarget:   targetSB != "",
		wakeR:          -1,
		wakeW:          -1,
		palette:        termcolor.ForWriter(cfg.Stdout),
	}

	// Pre-pairing fail-fast check: if --sandbox is running with --no-remote and remote pairing is requested, fail before pairing.
	if b.targetSB != "" && cfg.RemoteAddr != "" && !cfg.NoRemote {
		cands, err := b.listSandboxes()
		if err == nil {
			for _, c := range cands {
				if c.Name == b.targetSB && c.IsRunning && c.NoRemote && !c.HasProxyBridge {
					return nil, fmt.Errorf("sandbox %s uses --no-remote. Restart it without --no-remote", c.Name)
				}
			}
		}
	}

	return b, nil
}

func normalizeSandboxTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "agbox-") {
		return s
	}
	return "agbox-" + s
}

func (b *Broker) listSandboxes() ([]SandboxCandidate, error) {
	if b.cfg.ListSandboxes != nil {
		return b.cfg.ListSandboxes()
	}
	return DiscoverSandboxes(b.cfg.DataDir)
}

// DiscoverSandboxes scans $DATA_DIR/run/*/run.meta and probes remote.sock availability.
func DiscoverSandboxes(dataDir string) ([]SandboxCandidate, error) {
	if dataDir == "" {
		return nil, nil
	}
	runRoot := filepath.Join(dataDir, "run")
	entries, err := os.ReadDir(runRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []SandboxCandidate
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dirPath := filepath.Join(runRoot, entry.Name())
		if _, err := os.Lstat(filepath.Join(dirPath, "suspended")); err == nil {
			continue
		}
		if _, err := os.Lstat(filepath.Join(dirPath, "deleting")); err == nil {
			continue
		}
		meta, err := config.LoadRunMeta(filepath.Join(dirPath, "run.meta"))
		if err != nil || meta.Sandbox == "" {
			continue
		}
		sockPath := filepath.Join(dirPath, "remote.sock")
		hasBridge := false
		if meta.RemoteBridge {
			if _, sErr := remotebridge.QueryStatus(sockPath); sErr == nil {
				hasBridge = true
			}
		}
		proxySockPath := filepath.Join(dirPath, "proxy.sock")
		hasProxyBridge := false
		if meta.ProxyBridge {
			if _, pErr := proxybridge.QueryStatus(proxySockPath); pErr == nil {
				hasProxyBridge = true
			}
		}
		isDetached := isRegularNoFollow(filepath.Join(dirPath, "detached"))
		out = append(out, SandboxCandidate{
			Name:           meta.Sandbox,
			SockPath:       sockPath,
			ProxySockPath:  proxySockPath,
			Ephemeral:      strings.HasPrefix(meta.Sandbox, config.RunPrefix+"-"),
			NoRemote:       !meta.RemoteBridge,
			HasBridge:      hasBridge,
			HasProxyBridge: hasProxyBridge,
			IsRunning:      hasBridge || hasProxyBridge || isPIDAlive(meta.OwnerPID) || isDetached,
		})
	}
	slices.SortFunc(out, func(a, b SandboxCandidate) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

func isRegularNoFollow(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular()
}

func isPIDAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func (b *Broker) initWakePipe() error {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return fmt.Errorf("create wake pipe: %w", err)
	}
	b.wakeR = fds[0]
	b.wakeW = fds[1]
	return nil
}

func (b *Broker) closeWakePipe() {
	b.wakeMu.Lock()
	defer b.wakeMu.Unlock()
	if b.wakeR >= 0 {
		// Ignore wake pipe read-end close error during shutdown.
		_ = unix.Close(b.wakeR)
		b.wakeR = -1
	}
	if b.wakeW >= 0 {
		// Ignore wake pipe write-end close error during shutdown.
		_ = unix.Close(b.wakeW)
		b.wakeW = -1
	}
}

func (b *Broker) signalWake() {
	b.wakeMu.Lock()
	defer b.wakeMu.Unlock()
	if b.wakeW >= 0 {
		// Ignore EAGAIN or EPIPE on the non-blocking wake pipe.
		_, _ = unix.Write(b.wakeW, []byte{1})
	}
}

func (b *Broker) drainWake() {
	b.wakeMu.Lock()
	defer b.wakeMu.Unlock()
	if b.wakeR < 0 {
		return
	}
	var junk [64]byte
	for {
		n, err := unix.Read(b.wakeR, junk[:])
		if n <= 0 || err != nil {
			break
		}
	}
}

// Run pairs with the remote daemon, attaches to a sandbox, and runs the single-owner TTY actor.
func (b *Broker) Run(ctx context.Context) error {
	if err := b.initWakePipe(); err != nil {
		return err
	}
	defer b.closeWakePipe()

	polPath := b.reloader.Path()
	pol, denyAll, err := b.reloader.Current()
	if polPath != "" {
		if denyAll || err != nil || pol == nil {
			b.errf("[agbox-remote] Policy: %s (DENY-ALL: %v)\n", polPath, err)
		} else {
			b.outf("[agbox-remote] Policy: %s (%d rule(s), default=%s)\n", polPath, len(pol.Rules), pol.DefaultAction)
		}
	} else {
		b.outln("[agbox-remote] Policy: built-in default (default=ask)")
	}
	if b.audit.Path() != "" {
		b.outf("[agbox-remote] Audit log: %s\n", b.audit.Path())
	}

	defer b.sendByeAndClose()
	defer b.detachProxyBridge()
	if b.getRemoteAddr() != "" && !b.isNoRemote() {
		pairCtx, stopPairSig := signal.NotifyContext(ctx, syscall.SIGINT)
		err = b.pairRemote(pairCtx)
		stopPairSig()
		if err != nil {
			return err
		}
	} else {
		b.outln("[agbox-review] Running in proxy review mode (press [n] when idle to connect a remote daemon).")
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Broker manages SIGINT directly so single Ctrl-C cancels only the active foreground remote command.
	b.sigCh = make(chan os.Signal, 4)
	signal.Notify(b.sigCh, syscall.SIGINT)
	defer signal.Stop(b.sigCh)

	go func() {
		for {
			select {
			case <-runCtx.Done():
				return
			case <-b.sigCh:
				if b.sigPaused.Load() {
					continue
				}
				if b.cancelActiveRemoteExec() {
					b.queueLog("[agbox-remote] Sent CANCEL for active remote command.")
					b.signalWake()
					continue
				}
				b.queueLog("[agbox-remote] Exiting cleanly...")
				cancelRun()
				b.signalWake()
				return
			}
		}
	}()

	// Background 1 s policy hot-reloader.
	go b.policyWatchLoop(runCtx)

	// Background remote reader + automatic reconnect loop when paired.
	if b.getRemoteAddr() != "" && !b.isNoRemote() {
		b.startRemoteSupervisor(runCtx, cancelRun)
	}

	// Background sandbox bridge attach/re-attach supervisor.
	go b.sandboxAttachLoop(runCtx)

	return b.ttyActorLoop(runCtx, cancelRun)
}

func (b *Broker) getRemoteAddr() string {
	b.remoteMu.Lock()
	addr := b.remoteAddr
	b.remoteMu.Unlock()
	return addr
}

func (b *Broker) isNoRemote() bool {
	b.remoteMu.Lock()
	nr := b.noRemote
	b.remoteMu.Unlock()
	return nr
}

func (b *Broker) pairRemote(ctx context.Context) error {
	addr := b.getRemoteAddr()
	b.outf("[agbox-remote] Connecting to %s...\n", addr)
	dialer := &net.Dialer{Timeout: remoteproto.HandshakeTimeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", addr, err)
	}
	tlsConn := tls.Client(rawConn, remoteproto.ClientTLSConfig(b.id, nil))
	closeOnErr := true
	defer func() {
		if closeOnErr {
			// Ignore close error on failed pairing connection.
			_ = tlsConn.Close()
		}
	}()
	// Ignore deadline error because the TLS handshake fails closed on a broken socket.
	_ = tlsConn.SetDeadline(time.Now().Add(remoteproto.HandshakeTimeout))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS 1.3 handshake with %s: %w", addr, err)
	}
	st := tlsConn.ConnectionState()
	if len(st.PeerCertificates) != 1 {
		return errors.New("remote peer sent invalid certificate chain")
	}
	remoteDER := st.PeerCertificates[0].Raw
	remoteFP, _, err := remoteproto.VerifyPeerEd25519Cert([][]byte{remoteDER}, nil)
	if err != nil {
		return err
	}
	ekm, err := remoteproto.ExportPairingEKM(tlsConn)
	if err != nil {
		return err
	}

	// Ignore deadline error because frame I/O fails closed on a broken socket.
	_ = tlsConn.SetDeadline(time.Now().Add(remoteproto.CommitRevealTimeout))
	typ, payloadR, rawHelloR, err := remoteproto.ReadFrame(tlsConn, remoteproto.PreAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FrameHello {
		return fmt.Errorf("read remote HELLO: %v", err)
	}
	var helloR remoteproto.HelloPayload
	if err := remoteproto.DecodeStrict(payloadR, &helloR); err != nil || helloR.ProtoVer != remoteproto.ProtocolVersion || helloR.Role != "remote" {
		return errors.New("invalid remote HELLO payload")
	}

	helloH := remoteproto.HelloPayload{
		ProtoVer:     remoteproto.ProtocolVersion,
		Role:         "host",
		Capabilities: []string{remoteproto.CapabilityStreamExec},
	}
	rawHelloH, err := remoteproto.WriteFrame(tlsConn, remoteproto.FrameHello, helloH, remoteproto.PreAuthMaxFrameBytes)
	if err != nil {
		return err
	}

	transcript := remoteproto.ComputeTranscript(ekm, b.id.DER, remoteDER, rawHelloR, rawHelloH)

	// Vaudenay Move 1: send Commit_H.
	nonceH, err := remoteproto.RandomBytes32()
	if err != nil {
		return err
	}
	commitH := remoteproto.ComputeCommit(nonceH, transcript)
	if _, err := remoteproto.WriteFrame(tlsConn, remoteproto.FrameCommit, remoteproto.CommitPayload{
		CommitHex: hex.EncodeToString(commitH[:]),
	}, remoteproto.PreAuthMaxFrameBytes); err != nil {
		return err
	}

	// Vaudenay Move 2: receive N_R.
	typ, nonceRBytes, _, err := remoteproto.ReadFrame(tlsConn, remoteproto.PreAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FrameNonce {
		return fmt.Errorf("read remote pairing nonce: %v", err)
	}
	var nonceRMsg remoteproto.NoncePayload
	if err := remoteproto.DecodeStrict(nonceRBytes, &nonceRMsg); err != nil {
		return err
	}
	nonceR, err := remoteproto.DecodeHex32(nonceRMsg.NonceHex)
	if err != nil {
		return err
	}

	// Vaudenay Move 3: reveal N_H.
	if _, err := remoteproto.WriteFrame(tlsConn, remoteproto.FrameReveal, remoteproto.NoncePayload{
		NonceHex: hex.EncodeToString(nonceH[:]),
	}, remoteproto.PreAuthMaxFrameBytes); err != nil {
		return err
	}

	sas, sessionID := remoteproto.DeriveSASAndSession(transcript, nonceH, nonceR)

	promptCtx, cancelPrompt := context.WithTimeout(ctx, remoteproto.PairingPromptTimeout)
	defer cancelPrompt()
	stopWake := context.AfterFunc(promptCtx, b.signalWake)
	defer stopWake()
	// Ignore deadline error because the peer reader fails closed on a broken socket.
	_ = tlsConn.SetDeadline(time.Now().Add(remoteproto.PairingPromptTimeout + 5*time.Second))

	type peerPairRes struct {
		typ string
		err error
	}
	peerCh := make(chan peerPairRes, 1)
	go func() {
		pTyp, _, _, pErr := remoteproto.ReadFrame(tlsConn, remoteproto.PreAuthMaxFrameBytes)
		peerCh <- peerPairRes{typ: pTyp, err: pErr}
		if pErr != nil || pTyp != remoteproto.FramePairAck {
			cancelPrompt()
		}
	}()

	confirmed, err := b.confirmPairing(promptCtx, addr, helloR, sas)
	if err != nil || !confirmed {
		// Send best-effort rejection frame before closing the connection.
		_, _ = remoteproto.WriteFrame(tlsConn, remoteproto.FramePairReject, remoteproto.PairDecisionPayload{Reason: "rejected"}, remoteproto.PreAuthMaxFrameBytes)
		// Close the socket to unblock the peer reader goroutine.
		_ = tlsConn.Close()
		closeOnErr = false
		<-peerCh
		return errors.New("pairing rejected or timed out")
	}

	if _, err := remoteproto.WriteFrame(tlsConn, remoteproto.FramePairAck, remoteproto.PairDecisionPayload{}, remoteproto.PreAuthMaxFrameBytes); err != nil {
		// Close the socket to unblock the peer reader goroutine.
		_ = tlsConn.Close()
		closeOnErr = false
		<-peerCh
		return err
	}
	var pRes peerPairRes
	select {
	case pRes = <-peerCh:
	case <-promptCtx.Done():
		// Send best-effort timeout rejection frame before closing the connection.
		_, _ = remoteproto.WriteFrame(tlsConn, remoteproto.FramePairReject, remoteproto.PairDecisionPayload{Reason: "timeout"}, remoteproto.PreAuthMaxFrameBytes)
		// Close the socket to unblock the peer reader goroutine.
		_ = tlsConn.Close()
		closeOnErr = false
		<-peerCh
		return errors.New("pairing timed out waiting for remote confirmation")
	}
	if pRes.err != nil || pRes.typ != remoteproto.FramePairAck {
		return errors.New("remote peer rejected pairing")
	}

	// Clear the pairing deadline before entering the paired session loop.
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear pairing deadline: %w", err)
	}
	closeOnErr = false
	b.remoteMu.Lock()
	b.remoteConn = tlsConn
	b.remoteHello = helloR
	b.pinnedSrvFP = remoteFP
	b.sessionID = sessionID
	b.connSeq = 1
	b.paired = true
	b.remoteMu.Unlock()

	b.outf("[agbox-remote] Paired with %s@%s (uid=%d, %s, default_cwd=%s).\n",
		remoteproto.SanitizeLine(helloR.User),
		remoteproto.SanitizeLine(helloR.Host),
		helloR.UID,
		remoteproto.SanitizeLine(addr),
		remoteproto.SanitizeLine(helloR.DefaultCWD))
	return nil
}

func (b *Broker) confirmPairing(ctx context.Context, peerAddr string, hello remoteproto.HelloPayload, sas string) (bool, error) {
	if b.cfg.PromptConfirmPairing != nil {
		return b.cfg.PromptConfirmPairing(ctx, peerAddr, hello, sas)
	}
	b.outf("\n[agbox-remote] Remote peer: %s (%s@%s, uid=%d, %s)\n",
		remoteproto.SanitizeLine(peerAddr),
		remoteproto.SanitizeLine(hello.User),
		remoteproto.SanitizeLine(hello.Host),
		hello.UID,
		remoteproto.SanitizeLine(hello.OSArch))
	if hello.UID == 0 {
		b.errln("[agbox-remote] [WARNING: REMOTE DAEMON IS RUNNING AS ROOT (uid=0)]")
	}
	b.outf("[agbox-remote] Remote default cwd: %s\n", remoteproto.SanitizeLine(hello.DefaultCWD))
	b.outf("[agbox-remote] Pairing code: %s\n", sas)
	b.out("[agbox-remote] Confirm match [y/N]: ")

	line, err := b.readLinePoll(ctx)
	if err != nil {
		b.outln()
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

func (b *Broker) startRemoteSupervisor(runCtx context.Context, cancelRun context.CancelFunc) {
	remoteCtx, remoteCancel := context.WithCancel(runCtx)
	b.remoteMu.Lock()
	prev := b.remoteCancel
	b.remoteCancel = remoteCancel
	b.remoteMu.Unlock()
	if prev != nil {
		prev()
	}
	go b.remoteSupervisorLoop(remoteCtx, cancelRun)
}

func (b *Broker) sendByeAndCloseRemote() {
	b.remoteMu.Lock()
	conn := b.remoteConn
	b.remoteConn = nil
	b.remoteMu.Unlock()
	if conn != nil {
		b.remoteWrite.Lock()
		// Ignore deadline error during best-effort shutdown.
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		// Ignore BYE frame write error during best-effort shutdown.
		_, _ = remoteproto.WriteFrame(conn, remoteproto.FrameBye, nil, remoteproto.PreAuthMaxFrameBytes)
		b.remoteWrite.Unlock()
		// Ignore close error during shutdown.
		_ = conn.Close()
	}
}

func (b *Broker) sendByeAndClose() {
	b.remoteMu.Lock()
	rCancel := b.remoteCancel
	b.remoteCancel = nil
	b.remoteMu.Unlock()
	if rCancel != nil {
		rCancel()
	}
	b.sendByeAndCloseRemote()
	b.sbMu.Lock()
	bc := b.bridgeConn
	b.bridgeConn = nil
	b.sbMu.Unlock()
	if bc != nil {
		// Ignore bridge socket close error during shutdown.
		_ = bc.Close()
	}
}

func (b *Broker) writeRemoteFrame(frameType string, payload any) error {
	b.remoteMu.Lock()
	conn := b.remoteConn
	b.remoteMu.Unlock()
	if conn == nil {
		return net.ErrClosed
	}
	b.remoteWrite.Lock()
	defer b.remoteWrite.Unlock()
	// Ignore deadline error because WriteFrame returns any socket failure.
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_, err := remoteproto.WriteFrame(conn, frameType, payload, remoteproto.PostAuthMaxFrameBytes)
	return err
}

func (b *Broker) remoteSupervisorLoop(ctx context.Context, cancelRun context.CancelFunc) {
	for {
		b.remoteMu.Lock()
		conn := b.remoteConn
		b.remoteMu.Unlock()

		remoteBye := false
		if conn != nil {
			remoteBye = b.readRemoteUntilDrop(ctx, conn)
		}
		if ctx.Err() != nil {
			return
		}
		if remoteBye {
			b.failAllRespWaiters()
			b.cancelActiveStreamBySlot("")
			b.queueLog("[agbox-remote] Remote daemon closed the session cleanly.")
			cancelRun()
			b.signalWake()
			return
		}

		// Fail any in-flight exec waiter and cancel any active stream on unexpected TCP drop.
		b.failAllRespWaiters()
		b.cancelActiveStreamBySlot("")
		b.queueLog("[agbox-remote] Remote TCP connection lost. Attempting reconnect with pinned certificate...")
		b.signalWake()

		// Exponential reconnect backoff using pinned Cert_R + RESUME(session_id, conn_seq).
		backoff := 500 * time.Millisecond
		for ctx.Err() == nil {
			if err := b.reconnectOnce(ctx); err == nil {
				b.queueLog("[agbox-remote] Reconnected to remote daemon cleanly.")
				b.signalWake()
				break
			}
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > 5*time.Second {
				backoff = 5 * time.Second
			}
		}
	}
}

func (b *Broker) readRemoteUntilDrop(ctx context.Context, conn *tls.Conn) bool {
	stopPing := make(chan struct{})
	defer close(stopPing)
	go func() {
		ticker := time.NewTicker(remoteproto.HeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopPing:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := b.writeRemoteFrame(remoteproto.FramePing, nil); err != nil {
					return
				}
			}
		}
	}()

	for {
		// Ignore deadline error because ReadFrame fails closed on a broken socket.
		_ = conn.SetReadDeadline(time.Now().Add(remoteproto.ReadDeadTimeout))
		typ, payload, _, err := remoteproto.ReadFrame(conn, remoteproto.PostAuthMaxFrameBytes)
		if err != nil {
			b.remoteMu.Lock()
			if b.remoteConn == conn {
				b.remoteConn = nil
			}
			b.remoteMu.Unlock()
			// Ignore close error on dropped remote connection.
			_ = conn.Close()
			return false
		}
		switch typ {
		case remoteproto.FramePing:
			// Ignore pong write error because the read loop detects socket disconnect.
			_ = b.writeRemoteFrame(remoteproto.FramePong, nil)
		case remoteproto.FramePong:
		case remoteproto.FrameExecResp:
			var resp remoteproto.ExecResponse
			if err := remoteproto.DecodeStrict(payload, &resp); err == nil {
				b.deliverResp(resp)
			}
		case remoteproto.FrameExecStdout:
			var chunk remoteproto.StreamChunkPayload
			if err := remoteproto.DecodeStrict(payload, &chunk); err == nil {
				b.handleRemoteStreamChunk(false, chunk)
			}
		case remoteproto.FrameExecStderr:
			var chunk remoteproto.StreamChunkPayload
			if err := remoteproto.DecodeStrict(payload, &chunk); err == nil {
				b.handleRemoteStreamChunk(true, chunk)
			}
		case remoteproto.FrameExecExit:
			var ep remoteproto.ExecExitPayload
			if err := remoteproto.DecodeStrict(payload, &ep); err == nil {
				b.handleRemoteStreamExit(ep)
			}
		case remoteproto.FrameBye:
			b.remoteMu.Lock()
			if b.remoteConn == conn {
				b.remoteConn = nil
			}
			b.remoteMu.Unlock()
			// Ignore close error after receiving BYE.
			_ = conn.Close()
			return true
		}
	}
}

func (b *Broker) reconnectOnce(ctx context.Context) error {
	b.remoteMu.Lock()
	addr := b.remoteAddr
	pinned := b.pinnedSrvFP
	sid := b.sessionID
	b.remoteMu.Unlock()

	dialer := &net.Dialer{Timeout: remoteproto.HandshakeTimeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	tlsConn := tls.Client(rawConn, remoteproto.ClientTLSConfig(b.id, &pinned))
	closeOnErr := true
	defer func() {
		if closeOnErr {
			// Ignore close error on failed reconnect attempt.
			_ = tlsConn.Close()
		}
	}()
	// Ignore deadline error because the TLS handshake fails closed on a broken socket.
	_ = tlsConn.SetDeadline(time.Now().Add(remoteproto.HandshakeTimeout))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return err
	}
	// Ignore deadline error because frame I/O fails closed on a broken socket.
	_ = tlsConn.SetDeadline(time.Now().Add(remoteproto.CommitRevealTimeout))

	// Advance connSeq before sending RESUME so a lost RESUME_OK never stalls retries on a stale sequence.
	b.remoteMu.Lock()
	b.connSeq++
	nextSeq := b.connSeq
	b.remoteMu.Unlock()

	if _, err := remoteproto.WriteFrame(tlsConn, remoteproto.FrameResume, remoteproto.ResumePayload{
		SessionIDHex: hex.EncodeToString(sid[:]),
		ConnSeq:      nextSeq,
	}, remoteproto.PreAuthMaxFrameBytes); err != nil {
		return err
	}
	typ, payload, _, err := remoteproto.ReadFrame(tlsConn, remoteproto.PreAuthMaxFrameBytes)
	if err != nil || typ != remoteproto.FrameResumeOK {
		return errors.New("remote daemon rejected resume")
	}
	var okMsg remoteproto.ResumeOKPayload
	if err := remoteproto.DecodeStrict(payload, &okMsg); err != nil || okMsg.ConnSeq != nextSeq {
		return errors.New("invalid resume_ok sequence")
	}
	// Clear the resume deadline before returning the live socket to the reader loop.
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear resume deadline: %w", err)
	}
	closeOnErr = false

	b.remoteMu.Lock()
	b.remoteConn = tlsConn
	b.remoteMu.Unlock()
	return nil
}

func (b *Broker) deliverResp(resp remoteproto.ExecResponse) {
	b.respMu.Lock()
	ch, ok := b.respWaiters[resp.ReqID]
	if ok {
		delete(b.respWaiters, resp.ReqID)
	}
	b.respMu.Unlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

func (b *Broker) failAllRespWaiters() {
	b.respMu.Lock()
	waiters := b.respWaiters
	b.respWaiters = make(map[string]chan remoteproto.ExecResponse)
	b.respMu.Unlock()
	for _, ch := range waiters {
		close(ch)
	}
}

func (b *Broker) policyWatchLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			res := b.reloader.CheckReload()
			if res.Changed {
				if res.DenyAll {
					b.queueLog(fmt.Sprintf("[agbox-remote] ERROR: policy reload failed (%v). Failing closed: DENY-ALL until fixed.", res.Err))
				} else {
					b.queueLog(fmt.Sprintf("[agbox-remote] Policy reloaded (%s, %d rule(s), hash=%s).", b.reloader.Path(), res.RuleCount, res.HashHex))
					for _, w := range res.Warnings {
						b.queueLog("[agbox-remote] WARN: " + w)
					}
				}
				b.signalWake()
			}
		}
	}
}

func (b *Broker) sandboxAttachLoop(ctx context.Context) {
	waitState := ""
	for ctx.Err() == nil {
		b.sbMu.Lock()
		target := b.targetSB
		mySeq := b.switchSeq
		b.sbMu.Unlock()

		cands, err := b.listSandboxes()
		if err != nil {
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}

		var ready []SandboxCandidate
		for _, c := range cands {
			if b.candidateEligible(c) {
				ready = append(ready, c)
			}
		}

		var chosen *SandboxCandidate
		if target != "" {
			for i := range ready {
				if ready[i].Name == target {
					chosen = &ready[i]
					break
				}
			}
			if chosen == nil {
				wantState := "target:" + target
				if waitState != wantState {
					b.queueLog(fmt.Sprintf("[agbox-remote] Waiting for sandbox %s...", target))
					b.signalWake()
					waitState = wantState
				}
				select {
				case <-ctx.Done():
					return
				case sw := <-b.switchReqCh:
					if sw.seq > mySeq {
						waitState = ""
					}
				case <-time.After(500 * time.Millisecond):
				}
				continue
			}
		} else {
			switch len(ready) {
			case 0:
				if waitState != "zero" {
					b.queueLog("[agbox-remote] Waiting for a sandbox with remote bridge. Start 'agbox run ...' in another terminal.")
					b.signalWake()
					waitState = "zero"
				}
				select {
				case <-ctx.Done():
					return
				case sw := <-b.switchReqCh:
					if sw.seq > mySeq {
						waitState = ""
					}
				case <-time.After(500 * time.Millisecond):
				}
				continue
			case 1:
				chosen = &ready[0]
			default:
				if waitState != "multi" {
					b.sbMu.Lock()
					b.needSBSelect = true
					b.sbMu.Unlock()
					b.signalWake()
					waitState = "multi"
				}
				select {
				case <-ctx.Done():
					return
				case sw := <-b.switchReqCh:
					if sw.seq > mySeq {
						waitState = ""
					}
				case <-time.After(500 * time.Millisecond):
				}
				continue
			}
		}

		waitState = ""
		b.remoteMu.Lock()
		remoteAddr := b.remoteAddr
		remoteID := fmt.Sprintf("%s@%s",
			remoteproto.SanitizeLine(b.remoteHello.User),
			remoteproto.SanitizeLine(b.remoteHello.Host))
		b.remoteMu.Unlock()

		// Attach proxy.sock when available and not disabled.
		if chosen.HasProxyBridge && !b.cfg.NoProxy {
			b.attachProxyBridge(ctx, chosen.Name, chosen.ProxySockPath)
		}

		// Proxy-only sandbox or --no-remote: stay attached to proxy.sock until disconnect or switch.
		if !chosen.HasBridge || b.isNoRemote() {
			b.sbMu.Lock()
			if b.switchSeq != mySeq {
				b.sbMu.Unlock()
				b.detachProxyBridge()
				continue
			}
			b.activeSB = chosen.Name
			b.activeSBEph = chosen.Ephemeral
			b.needSBSelect = false
			b.sbMu.Unlock()
			b.waitProxyOnlySession(ctx, chosen.Name, mySeq)
			b.detachProxyBridge()
			b.sbMu.Lock()
			if b.activeSB == chosen.Name && b.bridgeConn == nil {
				b.activeSB = ""
				if !b.pinnedTarget && b.activeSBEph && b.targetSB == chosen.Name && b.switchSeq == mySeq {
					b.targetSB = ""
				}
				b.activeSBEph = false
			}
			b.sbMu.Unlock()
			continue
		}

		conn, err := remotebridge.DialAttach(chosen.SockPath, remoteAddr, remoteID, b.reloader.Path())
		if err != nil {
			b.detachProxyBridge()
			b.queueLog(fmt.Sprintf("[agbox-remote] Could not attach to %s (%v). Retrying...", chosen.Name, err))
			b.signalWake()
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-b.switchReqCh:
				timer.Stop()
			case <-timer.C:
			}
			continue
		}

		b.sbMu.Lock()
		if b.switchSeq != mySeq {
			b.sbMu.Unlock()
			// Ignore close error on superseded bridge socket.
			_ = conn.Close()
			b.detachProxyBridge()
			continue
		}
		b.activeSB = chosen.Name
		b.activeSBEph = chosen.Ephemeral
		b.bridgeConn = conn
		b.needSBSelect = false
		b.sbMu.Unlock()

		b.queueLog(fmt.Sprintf("[agbox-remote] Attached to sandbox %s.", chosen.Name))
		b.signalWake()

		b.readBridgeLoop(ctx, conn, chosen.Name, mySeq)
		b.detachProxyBridge()

		// Cancel any active or queued requests belonging to the disconnected sandbox.
		b.cancelSandboxRequests(chosen.Name)

		b.sbMu.Lock()
		if b.bridgeConn == conn {
			b.bridgeConn = nil
			b.activeSB = ""
			// Clear an interactively selected ephemeral PID target when it disconnects.
			if !b.pinnedTarget && b.activeSBEph && b.targetSB == chosen.Name && b.switchSeq == mySeq {
				b.targetSB = ""
			}
			b.activeSBEph = false
		}
		b.sbMu.Unlock()
		// Ignore close error on disconnected bridge socket.
		_ = conn.Close()

		if ctx.Err() == nil {
			b.queueLog(fmt.Sprintf("[agbox-remote] Sandbox %s disconnected. Keeping remote link alive.", chosen.Name))
			b.signalWake()
		}
	}
}

func (b *Broker) readBridgeLoop(ctx context.Context, conn *net.UnixConn, sandboxName string, mySeq uint64) {
	loopDone := make(chan struct{})
	defer close(loopDone)
	go func() {
		for {
			select {
			case <-loopDone:
				return
			case <-ctx.Done():
				// Ignore close error when unblocking the bridge read loop on shutdown.
				_ = conn.Close()
				return
			case sw := <-b.switchReqCh:
				if sw.seq <= mySeq {
					continue
				}
				b.sbMu.Lock()
				if b.switchSeq < sw.seq {
					b.targetSB = sw.name
					b.pinnedTarget = false
					b.needSBSelect = false
					b.switchSeq = sw.seq
				}
				b.sbMu.Unlock()
				// Ignore close error when switching to another sandbox bridge.
				_ = conn.Close()
				return
			}
		}
	}()

	for {
		typ, payload, _, err := remoteproto.ReadFrame(conn, remoteproto.PostAuthMaxFrameBytes)
		if err != nil || typ != "bridge" {
			return
		}
		var msg remoteproto.BridgeMessage
		if err := remoteproto.DecodeStrict(payload, &msg); err != nil {
			return
		}
		switch msg.Op {
		case "req":
			if msg.SlotID != "" && msg.Request != nil {
				b.enqueueGuestRequest(sandboxName, msg.SlotID, *msg.Request)
			}
		case "cancel":
			if msg.SlotID != "" {
				b.cancelGuestSlot(sandboxName, msg.SlotID)
				b.cancelActiveStreamBySlot(msg.SlotID)
			}
		case "stream_stdin":
			if msg.SlotID != "" && msg.Chunk != nil {
				b.handleBridgeStreamStdin(msg.SlotID, *msg.Chunk)
			}
		}
	}
}

func (b *Broker) candidateEligible(c SandboxCandidate) bool {
	if !b.cfg.NoProxy && c.HasProxyBridge {
		return true
	}
	if !b.isNoRemote() && c.HasBridge {
		return true
	}
	return false
}

func (b *Broker) waitProxyOnlySession(ctx context.Context, sbName string, mySeq uint64) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case sw := <-b.switchReqCh:
			if sw.seq > mySeq {
				b.sbMu.Lock()
				if b.switchSeq < sw.seq {
					b.targetSB = sw.name
					b.pinnedTarget = false
					b.needSBSelect = false
					b.switchSeq = sw.seq
				}
				b.sbMu.Unlock()
				return
			}
		case <-ticker.C:
			b.sbMu.Lock()
			connected := b.proxyConn != nil && b.activeProxySB == sbName
			b.sbMu.Unlock()
			if !connected {
				return
			}
		}
	}
}

func (b *Broker) writeBridgeMessage(msg remoteproto.BridgeMessage) error {
	b.sbMu.Lock()
	conn := b.bridgeConn
	b.sbMu.Unlock()
	if conn == nil {
		return net.ErrClosed
	}
	b.bridgeWrite.Lock()
	defer b.bridgeWrite.Unlock()
	// Ignore deadline error because WriteFrame returns any socket failure.
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := remoteproto.WriteFrame(conn, "bridge", msg, remoteproto.PostAuthMaxFrameBytes)
	return err
}

func (b *Broker) sendBridgeResp(sandbox, slotID string, resp remoteproto.ExecResponse) {
	if resp.Status == remoteproto.StatusDenied && resp.OperatorNote == "" {
		resp = remoteproto.DeniedResponse(slotID, "")
	} else {
		resp.ReqID = slotID
	}
	b.sbMu.Lock()
	conn := b.bridgeConn
	activeSB := b.activeSB
	b.sbMu.Unlock()
	if conn == nil || activeSB != sandbox {
		return
	}
	b.bridgeWrite.Lock()
	defer b.bridgeWrite.Unlock()
	if _, err := remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
		Op:       "resp",
		SlotID:   slotID,
		Response: &resp,
	}, remoteproto.PostAuthMaxFrameBytes); err != nil {
		b.errf("[agbox-remote] WARN: failed to send response for slot %s (%v). Sending uniform deny.\n", slotID, err)
		fallback := remoteproto.DeniedResponse(slotID, "")
		// Send best-effort fallback deny frame because the read loop handles bridge disconnect.
		_, _ = remoteproto.WriteFrame(conn, "bridge", remoteproto.BridgeMessage{
			Op:       "resp",
			SlotID:   slotID,
			Response: &fallback,
		}, remoteproto.PostAuthMaxFrameBytes)
	}
}

func (b *Broker) enqueueGuestRequest(sandbox, slotID string, req remoteproto.GuestRequest) {
	item := &queuedRequest{
		slotID:  slotID,
		sandbox: sandbox,
		req:     req,
	}
	b.queueMu.Lock()
	b.queue = append(b.queue, item)
	b.queueMu.Unlock()
	b.signalWake()
}

func (b *Broker) cancelGuestSlot(sandbox, slotID string) {
	b.queueMu.Lock()
	if b.activeItem != nil && b.activeItem.sandbox == sandbox && b.activeItem.slotID == slotID {
		b.activeItem.canceled.Store(true)
		cancel := b.activeExecCnl
		reqID := b.activeExecID
		b.queueMu.Unlock()
		if cancel != nil {
			cancel()
		}
		if reqID != "" {
			// Send best-effort cancel frame because the remote read loop detects disconnect.
			_ = b.writeRemoteFrame(remoteproto.FrameCancel, remoteproto.CancelPayload{ReqID: reqID})
		}
		b.signalWake()
		return
	}
	for i, item := range b.queue {
		if item.sandbox == sandbox && item.slotID == slotID {
			item.canceled.Store(true)
			b.queue = append(b.queue[:i], b.queue[i+1:]...)
			break
		}
	}
	b.queueMu.Unlock()
	b.signalWake()
}

func (b *Broker) cancelSandboxRequests(sandbox string) {
	b.queueMu.Lock()
	var cancel context.CancelFunc
	var reqID string
	if b.activeItem != nil && b.activeItem.sandbox == sandbox {
		b.activeItem.canceled.Store(true)
		cancel = b.activeExecCnl
		reqID = b.activeExecID
	}
	if len(b.queue) > 0 {
		kept := b.queue[:0]
		for _, item := range b.queue {
			if item.sandbox == sandbox {
				item.canceled.Store(true)
				continue
			}
			kept = append(kept, item)
		}
		b.queue = kept
	}
	b.queueMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if reqID != "" {
		// Send best-effort cancel frame because the remote read loop detects disconnect.
		_ = b.writeRemoteFrame(remoteproto.FrameCancel, remoteproto.CancelPayload{ReqID: reqID})
	}
	b.signalWake()
}

func (b *Broker) triggerSandboxReattach() {
	b.sbMu.Lock()
	if b.targetSB == "" && b.activeSB != "" {
		b.targetSB = b.activeSB
	}
	target := b.targetSB
	b.switchSeq++
	req := switchRequest{name: target, seq: b.switchSeq}
	select {
	case <-b.switchReqCh:
	default:
	}
	select {
	case b.switchReqCh <- req:
	default:
	}
	b.sbMu.Unlock()
}

func (b *Broker) requestSwitchSandbox(name string) {
	b.sbMu.Lock()
	b.targetSB = name
	b.pinnedTarget = false
	b.needSBSelect = false
	b.switchSeq++
	req := switchRequest{name: name, seq: b.switchSeq}
	select {
	case <-b.switchReqCh:
	default:
	}
	select {
	case b.switchReqCh <- req:
	default:
	}
	b.sbMu.Unlock()
}

func (b *Broker) consumeNeedSBSelect() bool {
	b.sbMu.Lock()
	defer b.sbMu.Unlock()
	if !b.needSBSelect {
		return false
	}
	b.needSBSelect = false
	return b.activeSB == "" && b.targetSB == ""
}

func (b *Broker) cancelActiveRemoteExec() bool {
	b.queueMu.Lock()
	cancel := b.activeExecCnl
	reqID := b.activeExecID
	b.queueMu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	if reqID != "" {
		// Send best-effort cancel frame because the remote read loop detects disconnect.
		_ = b.writeRemoteFrame(remoteproto.FrameCancel, remoteproto.CancelPayload{ReqID: reqID})
	}
	return true
}

func (b *Broker) queueLog(line string) {
	b.logMu.Lock()
	b.logBuf = append(b.logBuf, line)
	b.logMu.Unlock()
}

func (b *Broker) flushLogs(leadingNewline bool) bool {
	b.logMu.Lock()
	lines := b.logBuf
	b.logBuf = nil
	b.logMu.Unlock()
	if len(lines) == 0 {
		return false
	}
	if leadingNewline {
		b.outln()
	}
	for _, line := range lines {
		b.outln(line)
	}
	return true
}

func (b *Broker) popNextRequest() (*queuedRequest, int) {
	b.queueMu.Lock()
	defer b.queueMu.Unlock()
	for len(b.queue) > 0 {
		item := b.queue[0]
		b.queue = b.queue[1:]
		if item.canceled.Load() {
			continue
		}
		b.activeItem = item
		return item, len(b.queue)
	}
	b.activeItem = nil
	return nil, 0
}

func (b *Broker) ttyActorLoop(ctx context.Context, cancelRun context.CancelFunc) error {
	printedIdle := false
	for ctx.Err() == nil {
		if b.flushLogs(printedIdle) {
			printedIdle = false
		}

		if pItem, _ := b.popPriorityProxyItem(); pItem != nil {
			printedIdle = false
			b.processProxyItem(ctx, pItem)
			continue
		}

		item, queuedRest := b.popNextRequest()
		if item != nil {
			printedIdle = false
			b.processOneRequest(ctx, item, queuedRest)
			b.queueMu.Lock()
			b.activeItem = nil
			b.queueMu.Unlock()
			continue
		}

		if pAsk, _ := b.popProxyAskItem(); pAsk != nil {
			printedIdle = false
			b.processProxyItem(ctx, pAsk)
			continue
		}

		if b.consumeNeedSBSelect() {
			printedIdle = false
			if quit := b.handleAutoSelectSandboxPrompt(ctx); quit {
				cancelRun()
				return nil
			}
			continue
		}

		if !printedIdle {
			b.printIdlePrompt()
			printedIdle = true
		}

		line, woke, err := b.readIdleOrWake(ctx)
		if err != nil {
			b.flushLogs(printedIdle)
			return nil
		}
		if woke {
			continue
		}
		printedIdle = false
		cmd := strings.ToLower(strings.TrimSpace(line))
		switch cmd {
		case "":
		case "w":
			b.handleSwitchSandboxPrompt(ctx)
		case "t":
			b.outputReview = !b.outputReview
			b.responseReview = b.outputReview
			state := "OFF"
			if b.outputReview {
				state = "ON"
			}
			b.outf("[agbox-remote] Per-run output and response review is now %s.\n", state)
		case "c":
			b.handleSessionGrantsPrompt(ctx)
		case "k":
			b.handleCancelStreamPrompt(ctx)
		case "n":
			b.handleConnectRemotePrompt(ctx, ctx, cancelRun)
		case "q":
			cancelRun()
			return nil
		default:
			b.outln("[agbox-remote] Idle keys: [w] switch sandbox, [n] connect/disconnect remote, [t] toggle review, [c] session rules, [k] cancel stream, [q] quit")
		}
	}
	b.flushLogs(printedIdle)
	return nil
}

func (b *Broker) handleAutoSelectSandboxPrompt(ctx context.Context) bool {
	cands, err := b.listSandboxes()
	if err != nil {
		b.errf("[agbox-remote] List sandboxes failed: %v\n", err)
		return false
	}
	var ready []SandboxCandidate
	for _, c := range cands {
		if b.candidateEligible(c) {
			ready = append(ready, c)
		}
	}
	if len(ready) <= 1 {
		return false
	}
	b.outln("\nAvailable sandboxes:")
	for i, c := range ready {
		b.outf("  [%d] %s %s\n", i+1, c.Name, formatCandidateCaps(c))
	}
	b.outf("Select sandbox [1..%d] or [q]uit: ", len(ready))
	line, err := b.readLinePoll(ctx)
	if err != nil {
		return ctx.Err() != nil
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans == "q" || ans == "quit" {
		return true
	}
	idx, err := strconv.Atoi(ans)
	if err != nil || idx < 1 || idx > len(ready) {
		b.outln("[agbox-remote] Press [w] at the idle prompt to select a sandbox.")
		return false
	}
	chosen := ready[idx-1].Name
	b.requestSwitchSandbox(chosen)
	b.outf("[agbox-remote] Selecting %s...\n", chosen)
	return false
}

func formatCandidateCaps(c SandboxCandidate) string {
	var caps []string
	if c.HasProxyBridge {
		caps = append(caps, "proxy")
	}
	if c.HasBridge {
		caps = append(caps, "remote")
	}
	if len(caps) == 0 {
		return ""
	}
	return "(" + strings.Join(caps, ", ") + ")"
}

func (b *Broker) printIdlePrompt() {
	c := b.palette
	b.sbMu.Lock()
	sb := b.activeSB
	proxySB := b.activeProxySB
	b.sbMu.Unlock()
	if sb == "" {
		sb = "none"
	}
	rev := c.OnOff(b.outputReview, "ON", "OFF")
	streamInfo := ""
	hasStream := false
	b.streamMu.Lock()
	if b.activeStream != nil {
		hasStream = true
		streamInfo = ", streaming=" + c.BoldCyan(b.activeStream.reqID)
	}
	b.streamMu.Unlock()
	b.queueMu.Lock()
	proxyRuleCount := len(b.proxySessions)
	b.queueMu.Unlock()
	proxyState := c.OnOff(proxySB != "", "on", "off")
	var keys []string
	keys = append(keys, c.Cyan("[w]")+" switch", c.Cyan("[n]")+" remote", c.Cyan("[t]")+" review", c.Cyan("[c]")+" rules")
	if hasStream {
		keys = append(keys, c.BoldYellow("[k]")+" cancel-stream")
	}
	keys = append(keys, c.Dim("[q]")+" quit")
	b.outf("\n%s Idle (sandbox=%s, proxy=%s, output-review=%s, session-grants=%d, proxy-rules=%d%s) | %s: ",
		c.BoldCyan("[agbox-remote]"), c.Bold(sb), proxyState, rev, len(b.sessionGrants), proxyRuleCount, streamInfo, strings.Join(keys, "  "))
}

func (b *Broker) handleSwitchSandboxPrompt(ctx context.Context) {
	cands, err := b.listSandboxes()
	if err != nil {
		b.errf("[agbox-remote] List sandboxes failed: %v\n", err)
		return
	}
	var ready []SandboxCandidate
	for _, c := range cands {
		if b.candidateEligible(c) {
			ready = append(ready, c)
		}
	}
	if len(ready) == 0 {
		b.outln("[agbox-remote] No running sandboxes with remote bridge found.")
		return
	}
	b.outln("Available sandboxes:")
	for i, c := range ready {
		b.outf("  [%d] %s %s\n", i+1, c.Name, formatCandidateCaps(c))
	}
	b.out("Select sandbox [1..N] or Enter to cancel: ")
	line, err := b.readLinePoll(ctx)
	if err != nil {
		return
	}
	idx, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || idx < 1 || idx > len(ready) {
		return
	}
	chosen := ready[idx-1].Name
	b.requestSwitchSandbox(chosen)
	b.outf("[agbox-remote] Switching to %s...\n", chosen)
}

func (b *Broker) handleSessionGrantsPrompt(ctx context.Context) {
	b.queueMu.Lock()
	proxySnap := append([]proxypolicy.SessionRule(nil), b.proxySessions...)
	b.queueMu.Unlock()
	if len(b.sessionGrants) == 0 && len(proxySnap) == 0 {
		b.outln("[agbox-remote] No active exact-match session approvals.")
		return
	}
	if len(b.sessionGrants) > 0 {
		b.outln("Active command session approvals:")
		for i, g := range b.sessionGrants {
			b.outf("  [%d] %s (cwd=%s, review=%v)\n",
				i+1, remoteproto.FormatShellPreview(g.Executable, g.Args), remoteproto.SanitizeLine(g.CWD), g.OutputReview)
		}
	}
	if len(proxySnap) > 0 {
		b.outln("Active proxy session rules:")
		for i, sr := range proxySnap {
			b.outf("  [%d] %s %s %s:%d %s\n",
				i+1, sr.Action, sr.Method, remoteproto.SanitizeLine(sr.Host), sr.Port, remoteproto.SanitizeLine(sr.PathPrefix))
		}
	}
	b.out("Clear all session approvals? [y/N]: ")
	line, err := b.readLinePoll(ctx)
	if err != nil {
		return
	}
	if strings.ToLower(strings.TrimSpace(line)) == "y" {
		b.sessionGrants = nil
		b.queueMu.Lock()
		b.proxySessions = nil
		b.queueMu.Unlock()
		b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
			Op:          "session_rule",
			SessionRule: &remoteproto.ProxySessionRulePayload{Action: "clear"},
		})
		b.outln("[agbox-remote] Cleared all session rules.")
	}
}

func (b *Broker) processOneRequest(ctx context.Context, item *queuedRequest, queuedRest int) {
	// Always check for policy updates before evaluating every incoming request.
	relRes := b.reloader.CheckReload()
	if relRes.Changed {
		if relRes.DenyAll {
			b.errf("\n[agbox-remote] ERROR: policy reload failed (%v). Failing closed: DENY-ALL.\n", relRes.Err)
		} else {
			b.outf("\n[agbox-remote] Policy reloaded (%d rule(s), hash=%s).\n", relRes.RuleCount, relRes.HashHex)
		}
	}

	pol, denyAll, denyErr := b.reloader.Current()
	b.remoteMu.Lock()
	helloR := b.remoteHello
	remoteAddr := b.remoteAddr
	b.remoteMu.Unlock()
	remoteID := fmt.Sprintf("%s@%s",
		remoteproto.SanitizeLine(helloR.User),
		remoteproto.SanitizeLine(helloR.Host))

	var stdinBytes []byte
	var stdinSHA string
	if item.req.StdinB64 != "" {
		dec, err := base64.StdEncoding.DecodeString(item.req.StdinB64)
		if err != nil || len(dec) > remoteproto.MaxStdinBytes {
			b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, ""))
			return
		}
		stdinBytes = dec
		sum := sha256.Sum256(stdinBytes)
		stdinSHA = hex.EncodeToString(sum[:])
	}

	if denyAll {
		b.errf("[agbox-remote] DENIED [%s] (policy in DENY-ALL: %v)\n", item.sandbox, denyErr)
		b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, ""))
		b.logAudit(AuditEntry{
			Sandbox: item.sandbox, RemotePeer: remoteAddr, RemoteID: remoteID,
			ReqID: item.slotID, Executable: item.req.Executable, Args: item.req.Args,
			CWD: item.req.CWD, StdinSize: len(stdinBytes), StdinSHA256: stdinSHA,
			PolicyAction: "deny", OperatorEvent: "policy_deny_all", Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode,
		})
		return
	}

	effMaxOut := pol.Limits.MaxOutputBytes
	if b.cfg.MaxOutputBytes > 0 && b.cfg.MaxOutputBytes < effMaxOut {
		effMaxOut = b.cfg.MaxOutputBytes
	}
	if helloR.MaxOutputBytes > 0 && helloR.MaxOutputBytes < effMaxOut {
		effMaxOut = helloR.MaxOutputBytes
	}

	evalIn := remotepolicy.EvalInput{
		Executable:     item.req.Executable,
		Args:           item.req.Args,
		CWD:            item.req.CWD,
		DefaultCWD:     helloR.DefaultCWD,
		StdinSize:      len(stdinBytes),
		ExecTimeoutSec: item.req.ExecTimeoutSec,
		MaxOutputBytes: 0,
		Stream:         item.req.Stream,
	}
	dec := remotepolicy.Evaluate(pol, evalIn, b.sessionGrants)

	if dec.Action == remotepolicy.ActionDeny {
		b.outf("[agbox-remote] AUTO-DENY [%s]: %s (%s)\n",
			item.sandbox, remoteproto.FormatShellPreview(item.req.Executable, item.req.Args), dec.Reason)
		b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, ""))
		b.logAudit(AuditEntry{
			Sandbox: item.sandbox, RemotePeer: remoteAddr, RemoteID: remoteID,
			ReqID: item.slotID, Executable: item.req.Executable, Args: item.req.Args,
			CWD: item.req.CWD, StdinSize: len(stdinBytes), StdinSHA256: stdinSHA,
			PolicyAction: string(dec.Action), PolicyRuleID: dec.RuleID,
			OperatorEvent: "policy_deny", Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode,
		})
		return
	}

	stagedMaxOut := dec.MaxOutputBytes
	if effMaxOut > 0 && (stagedMaxOut <= 0 || effMaxOut < stagedMaxOut) {
		stagedMaxOut = effMaxOut
	}
	stagedTimeout := dec.MaxExecTimeoutSec
	if helloR.MaxExecTimeoutSec > 0 && (stagedTimeout <= 0 || helloR.MaxExecTimeoutSec < stagedTimeout) {
		stagedTimeout = helloR.MaxExecTimeoutSec
	}

	// Stage executable request (may be modified in Phase 1 [e]/[i]).
	staged := remoteproto.ExecRequest{
		ReqID:          fmt.Sprintf("req-%04d", b.reqCounter.Add(1)),
		Executable:     item.req.Executable,
		Args:           append([]string(nil), item.req.Args...),
		CWD:            item.req.CWD,
		StdinB64:       item.req.StdinB64,
		StdinSize:      len(stdinBytes),
		StdinSHA256:    stdinSHA,
		ExecTimeoutSec: stagedTimeout,
		MaxOutputBytes: stagedMaxOut,
		Reason:         item.req.Reason,
		AllowCWDScope:  dec.AllowCWDScope,
		DenyCWDScopes:  dec.DenyCWDScopes,
	}
	needOutputReview := b.outputReview || dec.OutputReview
	opEvent := "policy_allow"
	edited := false
	useStream := dec.Stream && !needOutputReview

	if item.req.Stream && needOutputReview {
		b.outf("[agbox-remote] DENIED [%s]: streaming cannot be combined with output review.\n", item.sandbox)
		b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, "streaming cannot be combined with output review"))
		return
	}

	if dec.Action == remotepolicy.ActionAsk {
		approved, reviewOut, streamApproved, note, wasEdited, addSession := b.runPhase1Prompt(ctx, item, queuedRest, helloR, dec, &staged, &stdinBytes, needOutputReview, pol)
		edited = wasEdited
		if !approved {
			b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, note))
			b.logAudit(AuditEntry{
				Sandbox: item.sandbox, RemotePeer: remoteAddr, RemoteID: remoteID,
				ReqID: staged.ReqID, Executable: staged.Executable, Args: staged.Args,
				CWD: staged.CWD, StdinSize: staged.StdinSize, StdinSHA256: staged.StdinSHA256,
				PolicyAction: string(dec.Action), PolicyRuleID: dec.RuleID,
				OperatorEvent: "phase1_deny", Edited: edited, Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode,
			})
			return
		}
		useStream = streamApproved && !reviewOut

		// Re-check policy after Phase 1 interactive wait to block TOCTOU bypasses.
		relAfter := b.reloader.CheckReload()
		if relAfter.Changed {
			if relAfter.DenyAll {
				b.errf("\n[agbox-remote] ERROR: policy reload failed (%v). Failing closed: DENY-ALL.\n", relAfter.Err)
			} else {
				b.outf("\n[agbox-remote] Policy reloaded (%d rule(s), hash=%s).\n", relAfter.RuleCount, relAfter.HashHex)
			}
		}
		polAfter, denyAllAfter, denyErrAfter := b.reloader.Current()
		if denyAllAfter {
			b.errf("[agbox-remote] DENIED [%s] (policy in DENY-ALL after Phase 1: %v)\n", item.sandbox, denyErrAfter)
			b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, ""))
			b.logAudit(AuditEntry{
				Sandbox: item.sandbox, RemotePeer: remoteAddr, RemoteID: remoteID,
				ReqID: staged.ReqID, Executable: staged.Executable, Args: staged.Args,
				CWD: staged.CWD, StdinSize: staged.StdinSize, StdinSHA256: staged.StdinSHA256,
				PolicyAction: "deny", OperatorEvent: "policy_deny_all", Edited: edited,
				Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode,
			})
			return
		}
		reEval := remotepolicy.Evaluate(polAfter, remotepolicy.EvalInput{
			Executable:     staged.Executable,
			Args:           staged.Args,
			CWD:            staged.CWD,
			DefaultCWD:     helloR.DefaultCWD,
			StdinSize:      staged.StdinSize,
			ExecTimeoutSec: staged.ExecTimeoutSec,
			MaxOutputBytes: staged.MaxOutputBytes,
			Stream:         useStream,
		}, nil)
		if reEval.Action == remotepolicy.ActionDeny {
			b.outf("[agbox-remote] DENIED [%s] after policy reload: %s (%s)\n",
				item.sandbox, remoteproto.FormatShellPreview(staged.Executable, staged.Args), reEval.Reason)
			b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, ""))
			b.logAudit(AuditEntry{
				Sandbox: item.sandbox, RemotePeer: remoteAddr, RemoteID: remoteID,
				ReqID: staged.ReqID, Executable: staged.Executable, Args: staged.Args,
				CWD: staged.CWD, StdinSize: staged.StdinSize, StdinSHA256: staged.StdinSHA256,
				PolicyAction: string(reEval.Action), PolicyRuleID: reEval.RuleID,
				OperatorEvent: "policy_deny", Edited: edited,
				Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode,
			})
			return
		}
		staged.DenyCWDScopes = reEval.DenyCWDScopes
		if reEval.MaxOutputBytes > 0 && (staged.MaxOutputBytes <= 0 || reEval.MaxOutputBytes < staged.MaxOutputBytes) {
			staged.MaxOutputBytes = reEval.MaxOutputBytes
		}
		if b.cfg.MaxOutputBytes > 0 && b.cfg.MaxOutputBytes < staged.MaxOutputBytes {
			staged.MaxOutputBytes = b.cfg.MaxOutputBytes
		}
		if helloR.MaxOutputBytes > 0 && helloR.MaxOutputBytes < staged.MaxOutputBytes {
			staged.MaxOutputBytes = helloR.MaxOutputBytes
		}
		if reEval.MaxExecTimeoutSec > 0 && (staged.ExecTimeoutSec <= 0 || reEval.MaxExecTimeoutSec < staged.ExecTimeoutSec) {
			staged.ExecTimeoutSec = reEval.MaxExecTimeoutSec
		}
		if helloR.MaxExecTimeoutSec > 0 && helloR.MaxExecTimeoutSec < staged.ExecTimeoutSec {
			staged.ExecTimeoutSec = helloR.MaxExecTimeoutSec
		}
		if reEval.OutputReview {
			reviewOut = true
			useStream = false
		}
		if item.req.Stream && reviewOut {
			b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, "streaming cannot be combined with output review"))
			return
		}
		pol = polAfter

		needOutputReview = reviewOut
		opEvent = "phase1_approve"
		if addSession && !useStream {
			effCWD := staged.CWD
			if effCWD == "" {
				effCWD = helloR.DefaultCWD
			}
			b.sessionGrants = append(b.sessionGrants, remotepolicy.SessionGrant{
				Executable:        staged.Executable,
				Args:              append([]string(nil), staged.Args...),
				CWD:               effCWD,
				MaxExecTimeoutSec: staged.ExecTimeoutSec,
				MaxOutputBytes:    staged.MaxOutputBytes,
				OutputReview:      needOutputReview,
			})
		}
	} else {
		b.outf("[agbox-remote] AUTO-ALLOW [%s]: %s (%s)\n",
			item.sandbox, remoteproto.FormatShellPreview(staged.Executable, staged.Args), dec.Reason)
	}

	if useStream {
		b.startStreamingExec(ctx, item, staged, pol, remoteID, dec)
		return
	}

	// Execute on remote daemon with live status and single Ctrl-C cancellation.
	resp, ok := b.executeOnRemote(ctx, item, staged)
	if !ok {
		b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, ""))
		b.logAudit(AuditEntry{
			Sandbox: item.sandbox, RemotePeer: remoteAddr, RemoteID: remoteID,
			ReqID: staged.ReqID, Executable: staged.Executable, Args: staged.Args,
			CWD: staged.CWD, StdinSize: staged.StdinSize, StdinSHA256: staged.StdinSHA256,
			PolicyAction: string(dec.Action), PolicyRuleID: dec.RuleID,
			OperatorEvent: opEvent + "_aborted", Edited: edited,
			Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode,
		})
		return
	}

	// Apply policy automatic secret redaction and always-on CLI --redact-pattern rules.
	// Ignore denyAll and err here. If hot-reload entered DENY-ALL after dispatch, redaction uses the pre-dispatch snapshot pol on the response.
	polNow, _, _ := b.reloader.Current()
	if polNow == nil {
		polNow = pol
	}
	polRedactor, rErr := remoteproto.NewRedactor(polNow.AutoRedact.AutoRedactEnabled(), polNow.AutoRedact.ExtraPatterns)
	if rErr != nil {
		b.errf("[agbox-remote] WARN: policy redactor failed (%v). Falling back to built-in redactor.\n", rErr)
		var fbErr error
		polRedactor, fbErr = remoteproto.NewRedactor(true, nil)
		if fbErr != nil {
			b.errf("[agbox-remote] ERROR: built-in redactor failed (%v). Denying.\n", fbErr)
			b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, ""))
			return
		}
	}

	stdoutBytes, outErr := base64.StdEncoding.DecodeString(resp.StdoutB64)
	stderrBytes, errErr := base64.StdEncoding.DecodeString(resp.StderrB64)
	if outErr != nil || errErr != nil {
		b.errf("[agbox-remote] ERROR: remote daemon returned invalid base64 output for %s. Denying.\n", staged.ReqID)
		b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, ""))
		b.logAudit(AuditEntry{
			Sandbox: item.sandbox, RemotePeer: remoteAddr, RemoteID: remoteID,
			ReqID: staged.ReqID, Executable: staged.Executable, Args: staged.Args,
			CWD: staged.CWD, StdinSize: staged.StdinSize, StdinSHA256: staged.StdinSHA256,
			PolicyAction: string(dec.Action), PolicyRuleID: dec.RuleID,
			OperatorEvent: "remote_output_decode_error", Edited: edited,
			Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode,
			DurationMS: resp.DurationMS,
		})
		return
	}
	stdoutBytes, rcOut := polRedactor.RedactBytes(stdoutBytes)
	stderrBytes, rcErr := polRedactor.RedactBytes(stderrBytes)
	stdoutBytes, cliOut := b.applyCLIRedact(stdoutBytes)
	stderrBytes, cliErr := b.applyCLIRedact(stderrBytes)
	resp.RedactedCount = rcOut + rcErr + cliOut + cliErr
	resp.StdoutB64 = base64.StdEncoding.EncodeToString(stdoutBytes)
	resp.StderrB64 = base64.StdEncoding.EncodeToString(stderrBytes)

	if needOutputReview && resp.Status != remoteproto.StatusDenied {
		finalOut, finalErr, dropped, approved, note := b.runPhase2Prompt(ctx, item, staged, resp, stdoutBytes, stderrBytes, polNow)
		if !approved {
			b.sendBridgeResp(item.sandbox, item.slotID, remoteproto.DeniedResponse(item.slotID, note))
			b.logAudit(AuditEntry{
				Sandbox: item.sandbox, RemotePeer: remoteAddr, RemoteID: remoteID,
				ReqID: staged.ReqID, Executable: staged.Executable, Args: staged.Args,
				CWD: staged.CWD, StdinSize: staged.StdinSize, StdinSHA256: staged.StdinSHA256,
				PolicyAction: string(dec.Action), PolicyRuleID: dec.RuleID,
				OperatorEvent: "phase2_deny", Edited: edited, Status: remoteproto.StatusDenied, ExitCode: remoteproto.DenyExitCode,
				DurationMS: resp.DurationMS, RedactedCount: resp.RedactedCount,
			})
			return
		}
		if dropped {
			resp.StdoutB64 = ""
			resp.StderrB64 = ""
			resp.DroppedOutput = true
		} else {
			resp.StdoutB64 = base64.StdEncoding.EncodeToString(finalOut)
			resp.StderrB64 = base64.StdEncoding.EncodeToString(finalErr)
		}
		opEvent = "phase2_approve"
	}

	if resp.Status == remoteproto.StatusDenied && resp.OperatorNote == "" {
		resp = remoteproto.DeniedResponse(item.slotID, "")
	} else {
		resp.ReqID = item.slotID
	}
	b.sendBridgeResp(item.sandbox, item.slotID, resp)
	b.logAudit(AuditEntry{
		Sandbox: item.sandbox, RemotePeer: remoteAddr, RemoteID: remoteID,
		ReqID: staged.ReqID, Executable: staged.Executable, Args: staged.Args,
		CWD: staged.CWD, StdinSize: staged.StdinSize, StdinSHA256: staged.StdinSHA256,
		PolicyAction: string(dec.Action), PolicyRuleID: dec.RuleID,
		OperatorEvent: opEvent, Edited: edited, Status: resp.Status, ExitCode: resp.ExitCode,
		DurationMS: resp.DurationMS, RedactedCount: resp.RedactedCount,
	})
}

func (b *Broker) applyCLIRedact(data []byte) ([]byte, int) {
	if len(b.cliRedactRules) == 0 || len(data) == 0 {
		return data, 0
	}
	cur := data
	total := 0
	replacement := []byte("[REDACTED:CUSTOM]")
	for _, re := range b.cliRedactRules {
		matches := re.FindAllIndex(cur, -1)
		if len(matches) == 0 {
			continue
		}
		total += len(matches)
		cur = re.ReplaceAll(cur, replacement)
	}
	if total == 0 {
		return data, 0
	}
	return cur, total
}

func (b *Broker) executeOnRemote(ctx context.Context, item *queuedRequest, req remoteproto.ExecRequest) (remoteproto.ExecResponse, bool) {
	if item.canceled.Load() {
		return remoteproto.ExecResponse{}, false
	}
	respCh := make(chan remoteproto.ExecResponse, 1)
	b.respMu.Lock()
	b.respWaiters[req.ReqID] = respCh
	b.respMu.Unlock()

	execCtx, cancelExec := context.WithCancel(ctx)
	b.queueMu.Lock()
	if item.canceled.Load() {
		b.queueMu.Unlock()
		cancelExec()
		b.respMu.Lock()
		delete(b.respWaiters, req.ReqID)
		b.respMu.Unlock()
		return remoteproto.ExecResponse{}, false
	}
	b.activeExecID = req.ReqID
	b.activeExecCnl = cancelExec
	b.queueMu.Unlock()
	defer func() {
		cancelExec()
		b.queueMu.Lock()
		b.activeExecID = ""
		b.activeExecCnl = nil
		b.queueMu.Unlock()
		b.respMu.Lock()
		delete(b.respWaiters, req.ReqID)
		b.respMu.Unlock()
	}()

	if item.canceled.Load() {
		return remoteproto.ExecResponse{}, false
	}
	if err := b.writeRemoteFrame(remoteproto.FrameExecReq, req); err != nil {
		b.errf("[agbox-remote] Failed to send request %s: %v\n", req.ReqID, err)
		return remoteproto.ExecResponse{}, false
	}

	start := time.Now()
	preview := remoteproto.FormatShellPreview(req.Executable, req.Args)
	if len(preview) > 60 {
		preview = preview[:57] + "..."
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	b.outf("[agbox-remote] Running [%s] %s (Ctrl-C to cancel command)\n", req.ReqID, preview)
	for {
		select {
		case resp, open := <-respCh:
			if !open || item.canceled.Load() {
				return remoteproto.ExecResponse{}, false
			}
			return resp, true
		case <-execCtx.Done():
			return remoteproto.ExecResponse{}, false
		case <-ticker.C:
			if item.canceled.Load() {
				// Send best-effort cancel frame because the remote read loop detects disconnect.
				_ = b.writeRemoteFrame(remoteproto.FrameCancel, remoteproto.CancelPayload{ReqID: req.ReqID})
				return remoteproto.ExecResponse{}, false
			}
			elapsed := int(time.Since(start).Seconds())
			if elapsed > 0 && elapsed%10 == 0 {
				b.outf("[agbox-remote] Running [%s] %s (%ds elapsed, Ctrl-C to cancel)\n", req.ReqID, preview, elapsed)
			}
		}
	}
}

func (b *Broker) askTimeoutDuration(pol *remotepolicy.Policy) time.Duration {
	if b.cfg.AskTimeout > 0 {
		return b.cfg.AskTimeout
	}
	if pol != nil && pol.Limits.AskTimeoutSec > 0 {
		return time.Duration(pol.Limits.AskTimeoutSec) * time.Second
	}
	return time.Duration(remoteproto.DefaultAskTimeoutSec) * time.Second
}

func (b *Broker) runPhase1Prompt(
	ctx context.Context,
	item *queuedRequest,
	queuedRest int,
	helloR remoteproto.HelloPayload,
	dec remotepolicy.Decision,
	staged *remoteproto.ExecRequest,
	stdinBytes *[]byte,
	needOutputReview bool,
	pol *remotepolicy.Policy,
) (approved bool, reviewOut bool, streamApproved bool, denyNote string, edited bool, addSession bool) {
	// Flush unread terminal input before presenting Phase 1 so stray idle input never approves.
	b.flushStdinTTY()

	reviewOut = needOutputReview
	remaining := b.askTimeoutDuration(pol)

	for {
		if item.canceled.Load() {
			b.outln("[agbox-remote] Guest canceled request.")
			return false, false, false, "", edited, false
		}
		b.printPhase1Card(item, queuedRest, helloR, dec, *staged, *stdinBytes, reviewOut, edited)

		hasStdin := len(*stdinBytes) > 0
		stdinUTF8 := hasStdin && !remoteproto.IsBinary(*stdinBytes)
		canSession := !item.req.Stream && !hasStdin && !remotepolicy.IsInterpreterOrWrapper(staged.Executable)
		canStream := !reviewOut && !b.outputReview && b.remoteSupportsStream()

		c := b.palette
		var actions []string
		if !item.req.Stream {
			actions = append(actions, c.BoldGreen("[a]pprove"))
			if !reviewOut {
				actions = append(actions, c.Cyan("[o]utput-review+approve"))
			}
		}
		if canStream {
			actions = append(actions, c.BoldGreen("[l]ive-stream"))
		}
		if canSession {
			actions = append(actions, c.Cyan("[s]ession-exact"))
		}
		actions = append(actions, c.Yellow("[e]dit"))
		if stdinUTF8 {
			actions = append(actions, c.Yellow("[i]edit-stdin"))
		}
		if hasStdin {
			actions = append(actions, c.Cyan("[v]iew-stdin"))
		}
		actions = append(actions, c.Red("[m]deny-with-note"), c.BoldRed("[d]eny (default)"))
		b.outf("%s (%s): ", c.Bold("Choice"), strings.Join(actions, "  "))

		promptStart := time.Now()
		pCtx, pCancel := context.WithTimeout(ctx, remaining)
		line, err := b.readLinePollCancel(pCtx, &item.canceled)
		pCancel()
		elapsed := time.Since(promptStart)
		remaining -= elapsed

		if item.canceled.Load() {
			b.outln("\n[agbox-remote] Guest canceled request.")
			return false, false, false, "", edited, false
		}
		if err != nil {
			b.outln("\n[agbox-remote] Approval timed out or aborted. Denying.")
			return false, false, false, "", edited, false
		}

		choice := strings.ToLower(strings.TrimSpace(line))
		switch choice {
		case "", "d", "deny":
			return false, false, false, "", edited, false
		case "a", "approve":
			if !item.req.Stream {
				return true, reviewOut, false, "", edited, false
			}
		case "o":
			if !item.req.Stream && !reviewOut {
				return true, true, false, "", edited, false
			}
		case "l":
			if canStream {
				return true, false, true, "", edited, false
			}
		case "s":
			if canSession {
				return true, reviewOut, false, "", edited, true
			}
		case "m":
			b.out("Operator note for agent (1 line, Enter to omit): ")
			nCtx, nCancel := context.WithTimeout(ctx, 30*time.Second)
			noteLine, nErr := b.readLinePollCancel(nCtx, &item.canceled)
			nCancel()
			if item.canceled.Load() || nErr != nil {
				return false, false, false, "", edited, false
			}
			return false, false, false, remoteproto.SanitizeLine(strings.TrimSpace(noteLine)), edited, false
		case "v":
			if hasStdin {
				// Ask-timeout stays paused while pager is open.
				b.viewText(ctx, remoteproto.SanitizeMultiline(string(*stdinBytes), "  ", 0, 0))
			}
		case "e":
			// Ask-timeout stays paused while editor is open.
			if ok := b.editPhase1Request(ctx, item, staged, &reviewOut, helloR); ok {
				edited = true
			}
		case "i":
			if stdinUTF8 {
				if ok := b.editPhase1Stdin(ctx, staged, stdinBytes); ok {
					edited = true
				}
			}
		default:
			b.outf("[agbox-remote] Unknown choice %q.\n", remoteproto.SanitizeLine(choice))
		}
		if remaining <= 0 {
			b.outln("[agbox-remote] Approval timed out. Denying.")
			return false, false, false, "", edited, false
		}
	}
}

func (b *Broker) printPhase1Card(
	item *queuedRequest,
	queuedRest int,
	helloR remoteproto.HelloPayload,
	dec remotepolicy.Decision,
	req remoteproto.ExecRequest,
	stdinBytes []byte,
	reviewOut bool,
	edited bool,
) {
	c := b.palette
	tag := ""
	if edited {
		tag = " " + c.BoldYellow("[EDITED]")
	}
	qStr := ""
	if queuedRest > 0 {
		qStr = fmt.Sprintf(" [queued: %d]", queuedRest)
	}
	revStr := c.OnOff(reviewOut, "ON", "OFF")
	header := fmt.Sprintf("================ PHASE 1: REMOTE COMMAND REVIEW%s%s ================", tag, qStr)
	b.outf("\n%s\n", c.BoldCyan(header))
	b.outf("%s %s\n", c.Dim("Sandbox:      "), c.Bold(remoteproto.SanitizeLine(item.sandbox)))
	b.outf("%s %s@%s (uid=%d) [%s]\n",
		c.Dim("Target:       "),
		remoteproto.SanitizeLine(helloR.User), remoteproto.SanitizeLine(helloR.Host), helloR.UID, remoteproto.SanitizeLine(b.getRemoteAddr()))
	if helloR.UID == 0 {
		b.outln(c.BoldRed("WARNING:       REMOTE DAEMON IS RUNNING AS ROOT (uid=0)"))
	}
	b.outf("%s %s (%s) | output-review=%s | timeout=%ds | max-output=%d\n",
		c.Dim("Policy:       "),
		c.Yellow(string(dec.Action)), remoteproto.SanitizeLine(dec.Reason), revStr, req.ExecTimeoutSec, req.MaxOutputBytes)
	b.outf("%s %s\n", c.Dim("Command:      "), c.Bold(remoteproto.FormatShellPreview(req.Executable, req.Args)))
	b.outf("%s %q\n", c.Dim("  argv[0]:    "), remoteproto.SanitizeLine(req.Executable))
	for i, a := range req.Args {
		b.outf("%s %q\n", c.Dim(fmt.Sprintf("  argv[%d]:    ", i+1)), remoteproto.SanitizeLine(a))
	}
	cwdShown := req.CWD
	if cwdShown == "" {
		cwdShown = helloR.DefaultCWD + " (default)"
	}
	b.outf("%s %s\n", c.Dim("CWD:          "), remoteproto.SanitizeLine(cwdShown))
	if req.Reason != "" {
		b.outf("%s %s\n", c.Dim("Reason:       "), remoteproto.SanitizeLine(req.Reason))
	}
	if item.req.Stream {
		b.outf("%s %s\n", c.Dim("Stream:       "), c.BoldCyan("REQUESTED (real-time pipes, no PTY, best-effort redaction, output review disabled)"))
	}
	if len(stdinBytes) > 0 {
		kind := "utf-8"
		if remoteproto.IsBinary(stdinBytes) {
			kind = "binary"
		}
		b.outf("%s %d bytes (%s, sha256=%s)\n", c.Dim("Stdin:        "), len(stdinBytes), kind, req.StdinSHA256[:16])
		if kind == "utf-8" {
			b.outln(remoteproto.SanitizeMultiline(string(stdinBytes), "  | ", 8, 1024))
		}
	} else if item.req.Stream {
		b.outf("%s %s\n", c.Dim("Stdin:        "), c.Cyan("(live stream)"))
	} else {
		b.outf("%s %s\n", c.Dim("Stdin:        "), c.Dim("(empty)"))
	}
	b.outln(c.Dim("====================================================================="))
}

func (b *Broker) editPhase1Request(ctx context.Context, item *queuedRequest, staged *remoteproto.ExecRequest, reviewOut *bool, helloR remoteproto.HelloPayload) bool {
	draft := editRequestPayload{
		Executable:     staged.Executable,
		Args:           append([]string(nil), staged.Args...),
		CWD:            staged.CWD,
		ExecTimeoutSec: staged.ExecTimeoutSec,
		MaxOutputBytes: staged.MaxOutputBytes,
		OutputReview:   *reviewOut,
	}
	raw, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		b.errf("[agbox-remote] Edit aborted: encode draft: %v\n", err)
		return false
	}
	raw = remoteproto.EscapeJSONControls(append(raw, '\n'))

	for {
		if item.canceled.Load() {
			return false
		}
		editedRaw, err := b.editBytes(ctx, "req", raw)
		if err != nil {
			b.errf("[agbox-remote] Edit aborted: %v\n", err)
			return false
		}
		var next editRequestPayload
		if err := remoteproto.DecodeStrict(editedRaw, &next); err != nil {
			if !b.askRetryEdit(ctx, &item.canceled, fmt.Sprintf("invalid JSON (%v)", err)) {
				return false
			}
			raw = editedRaw
			continue
		}
		if err := remotepolicy.ValidateExecutable(next.Executable); err != nil {
			if !b.askRetryEdit(ctx, &item.canceled, err.Error()) {
				return false
			}
			raw = editedRaw
			continue
		}
		var nulErr string
		for i, a := range next.Args {
			if strings.IndexByte(a, 0) >= 0 {
				nulErr = fmt.Sprintf("args[%d] contains NUL byte", i)
				break
			}
		}
		if nulErr != "" {
			if !b.askRetryEdit(ctx, &item.canceled, nulErr) {
				return false
			}
			raw = editedRaw
			continue
		}
		if err := remotepolicy.ValidateCWD(next.CWD); err != nil {
			if !b.askRetryEdit(ctx, &item.canceled, err.Error()) {
				return false
			}
			raw = editedRaw
			continue
		}

		// Re-reload policy and check DENY-ALL + hard caps + deny rules before accepting edit.
		b.reloader.CheckReload()
		pol, denyAll, dErr := b.reloader.Current()
		if denyAll {
			b.errf("[agbox-remote] Policy is in DENY-ALL (%v). Edit rejected.\n", dErr)
			return false
		}
		capOut := pol.Limits.MaxOutputBytes
		if b.cfg.MaxOutputBytes > 0 && b.cfg.MaxOutputBytes < capOut {
			capOut = b.cfg.MaxOutputBytes
		}
		if helloR.MaxOutputBytes > 0 && helloR.MaxOutputBytes < capOut {
			capOut = helloR.MaxOutputBytes
		}
		if capOut > remoteproto.MaxOutputBytes {
			capOut = remoteproto.MaxOutputBytes
		}
		if next.MaxOutputBytes <= 0 || next.MaxOutputBytes > capOut {
			next.MaxOutputBytes = capOut
		}
		capTimeout := pol.Limits.MaxExecTimeoutSec
		if helloR.MaxExecTimeoutSec > 0 && helloR.MaxExecTimeoutSec < capTimeout {
			capTimeout = helloR.MaxExecTimeoutSec
		}
		if next.ExecTimeoutSec <= 0 || next.ExecTimeoutSec > capTimeout {
			next.ExecTimeoutSec = capTimeout
		}
		checkDec := remotepolicy.Evaluate(pol, remotepolicy.EvalInput{
			Executable:     next.Executable,
			Args:           next.Args,
			CWD:            next.CWD,
			DefaultCWD:     helloR.DefaultCWD,
			StdinSize:      staged.StdinSize,
			ExecTimeoutSec: next.ExecTimeoutSec,
			MaxOutputBytes: next.MaxOutputBytes,
		}, nil)
		if checkDec.Action == remotepolicy.ActionDeny {
			b.errf("[agbox-remote] WARN: edited command matches policy DENY (%s).\n", checkDec.Reason)
			if !b.askRetryEdit(ctx, &item.canceled, "edited command violates a deny rule") {
				return false
			}
			raw = editedRaw
			continue
		}

		b.outf("[agbox-remote] Diff: %s  ->  %s\n",
			remoteproto.FormatShellPreview(staged.Executable, staged.Args),
			remoteproto.FormatShellPreview(next.Executable, next.Args))
		staged.Executable = next.Executable
		staged.Args = next.Args
		staged.CWD = next.CWD
		staged.ExecTimeoutSec = next.ExecTimeoutSec
		staged.MaxOutputBytes = next.MaxOutputBytes
		staged.DenyCWDScopes = checkDec.DenyCWDScopes
		*reviewOut = next.OutputReview
		return true
	}
}

func (b *Broker) editPhase1Stdin(ctx context.Context, staged *remoteproto.ExecRequest, stdinBytes *[]byte) bool {
	editedRaw, err := b.editBytes(ctx, "stdin", *stdinBytes)
	if err != nil {
		b.errf("[agbox-remote] Stdin edit aborted: %v\n", err)
		return false
	}
	if len(editedRaw) > remoteproto.MaxStdinBytes {
		b.errf("[agbox-remote] Edited stdin exceeds %d bytes. Keeping previous stdin.\n", remoteproto.MaxStdinBytes)
		return false
	}
	*stdinBytes = editedRaw
	staged.StdinSize = len(editedRaw)
	if len(editedRaw) == 0 {
		staged.StdinB64 = ""
		staged.StdinSHA256 = ""
	} else {
		staged.StdinB64 = base64.StdEncoding.EncodeToString(editedRaw)
		sum := sha256.Sum256(editedRaw)
		staged.StdinSHA256 = hex.EncodeToString(sum[:])
	}
	return true
}

func (b *Broker) runPhase2Prompt(
	ctx context.Context,
	item *queuedRequest,
	req remoteproto.ExecRequest,
	resp remoteproto.ExecResponse,
	stdoutBytes, stderrBytes []byte,
	pol *remotepolicy.Policy,
) (finalOut, finalErr []byte, dropped, approved bool, denyNote string) {
	// Flush unread terminal input before presenting Phase 2 so stray execution-time keystrokes never approve.
	b.flushStdinTTY()

	curOut := append([]byte(nil), stdoutBytes...)
	curErr := append([]byte(nil), stderrBytes...)
	remaining := b.askTimeoutDuration(pol)

	for {
		if item.canceled.Load() {
			return nil, nil, false, false, ""
		}
		outBin := remoteproto.IsBinary(curOut)
		errBin := remoteproto.IsBinary(curErr)
		hasOut := len(curOut) > 0
		hasErr := len(curErr) > 0

		c := b.palette
		exitStr := fmt.Sprintf("%d", resp.ExitCode)
		if resp.ExitCode == 0 {
			exitStr = c.BoldGreen(exitStr)
		} else {
			exitStr = c.BoldRed(exitStr)
		}
		b.outf("\n%s\n", c.BoldBlue(fmt.Sprintf("================ PHASE 2: OUTPUT REVIEW [%s] ================", req.ReqID)))
		b.outf("%s %s\n", c.Dim("Command: "), c.Bold(remoteproto.FormatShellPreview(req.Executable, req.Args)))
		b.outf("%s status=%s exit=%s duration=%dms auto-redacted=%d\n",
			c.Dim("Result:  "), resp.Status, exitStr, resp.DurationMS, resp.RedactedCount)
		b.outf("%s %d bytes (truncated=%v, binary=%v)\n", c.Dim("Stdout:  "), len(curOut), resp.StdoutTruncated, outBin)
		if hasOut && !outBin {
			b.outln(remoteproto.SanitizeMultiline(string(curOut), "  out| ", 12, 2048))
		}
		b.outf("%s %d bytes (truncated=%v, binary=%v)\n", c.Dim("Stderr:  "), len(curErr), resp.StderrTruncated, errBin)
		if hasErr && !errBin {
			b.outln(remoteproto.SanitizeMultiline(string(curErr), "  err| ", 8, 1024))
		}
		b.outln(c.Dim("=============================================================="))

		var actions []string
		actions = append(actions, c.BoldGreen("[a]pprove"))
		if hasOut || hasErr {
			actions = append(actions, c.Cyan("[v]iew-full"))
		}
		canEditOut := hasOut && !outBin
		canEditErr := hasErr && !errBin
		switch {
		case canEditOut && canEditErr:
			actions = append(actions, c.Yellow("[r1]redact-stdout"), c.Yellow("[r2]redact-stderr"))
		case canEditOut:
			actions = append(actions, c.Yellow("[r]edact-stdout"))
		case canEditErr:
			actions = append(actions, c.Yellow("[r]edact-stderr"))
		}
		if hasOut || hasErr {
			actions = append(actions, c.Yellow("[x]drop-output"))
		}
		actions = append(actions, c.Red("[m]deny-with-note"), c.BoldRed("[d]eny (default)"))
		b.outf("%s (%s): ", c.Bold("Choice"), strings.Join(actions, "  "))

		promptStart := time.Now()
		pCtx, pCancel := context.WithTimeout(ctx, remaining)
		line, err := b.readLinePollCancel(pCtx, &item.canceled)
		pCancel()
		elapsed := time.Since(promptStart)
		remaining -= elapsed

		if item.canceled.Load() || err != nil {
			b.outln("\n[agbox-remote] Output review timed out or aborted. Denying.")
			return nil, nil, false, false, ""
		}

		choice := strings.ToLower(strings.TrimSpace(line))
		switch choice {
		case "", "d", "deny":
			return nil, nil, false, false, ""
		case "a", "approve":
			return curOut, curErr, false, true, ""
		case "x":
			if hasOut || hasErr {
				return nil, nil, true, true, ""
			}
		case "m":
			b.out("Operator note for agent (1 line, Enter to omit): ")
			nCtx, nCancel := context.WithTimeout(ctx, 30*time.Second)
			noteLine, nErr := b.readLinePollCancel(nCtx, &item.canceled)
			nCancel()
			if item.canceled.Load() || nErr != nil {
				return nil, nil, false, false, ""
			}
			return nil, nil, false, false, remoteproto.SanitizeLine(strings.TrimSpace(noteLine))
		case "v":
			if hasOut || hasErr {
				var full strings.Builder
				if hasOut {
					full.WriteString("=== STDOUT ===\n")
					full.WriteString(remoteproto.SanitizeMultiline(string(curOut), "", 0, 0))
					full.WriteByte('\n')
				}
				if hasErr {
					full.WriteString("=== STDERR ===\n")
					full.WriteString(remoteproto.SanitizeMultiline(string(curErr), "", 0, 0))
					full.WriteByte('\n')
				}
				b.viewText(ctx, full.String())
			}
		case "r":
			if canEditOut && !canEditErr {
				if ed, ok := b.editPhase2Stream(ctx, "stdout", curOut, len(curErr)); ok {
					curOut = ed
				}
			} else if canEditErr && !canEditOut {
				if ed, ok := b.editPhase2Stream(ctx, "stderr", curErr, len(curOut)); ok {
					curErr = ed
				}
			}
		case "r1":
			if canEditOut {
				if ed, ok := b.editPhase2Stream(ctx, "stdout", curOut, len(curErr)); ok {
					curOut = ed
				}
			}
		case "r2":
			if canEditErr {
				if ed, ok := b.editPhase2Stream(ctx, "stderr", curErr, len(curOut)); ok {
					curErr = ed
				}
			}
		default:
			b.outf("[agbox-remote] Unknown choice %q.\n", remoteproto.SanitizeLine(choice))
		}
		if remaining <= 0 {
			b.outln("[agbox-remote] Output review timed out. Denying.")
			return nil, nil, false, false, ""
		}
	}
}

func (b *Broker) editPhase2Stream(ctx context.Context, prefix string, cur []byte, otherLen int) ([]byte, bool) {
	ed, err := b.editBytes(ctx, prefix, cur)
	if err != nil {
		b.errf("[agbox-remote] Edit aborted: %v\n", err)
		return nil, false
	}
	if len(ed)+otherLen > remoteproto.MaxOutputBytes {
		b.errf("[agbox-remote] Edit aborted: combined output exceeds %d bytes\n", remoteproto.MaxOutputBytes)
		return nil, false
	}
	return ed, true
}

func (b *Broker) askRetryEdit(ctx context.Context, canceled *atomic.Bool, errMsg string) bool {
	if canceled != nil && canceled.Load() {
		return false
	}
	b.errf("[agbox-remote] Edit check error: %s\n", errMsg)
	b.out("Choice ([e] re-edit draft  [d] cancel edit): ")
	line, err := b.readLinePollCancel(ctx, canceled)
	if err != nil || (canceled != nil && canceled.Load()) {
		return false
	}
	return strings.ToLower(strings.TrimSpace(line)) == "e"
}

func (b *Broker) suspendSignals() func() {
	b.sigPaused.Store(true)
	return func() {
		b.sigPaused.Store(false)
	}
}

func (b *Broker) editBytes(ctx context.Context, prefix string, content []byte) ([]byte, error) {
	if b.cfg.EditBytes != nil {
		return b.cfg.EditBytes(ctx, prefix, content)
	}
	return EditBytesInEditor(ctx, b.cfg.DataDir, prefix, content, remoteproto.MaxOutputBytes, b.cfg.Getenv, b.cfg.Stdin, b.cfg.Stdout, b.cfg.Stderr, b.suspendSignals)
}

func (b *Broker) viewText(ctx context.Context, text string) {
	if b.cfg.ViewText != nil {
		b.cfg.ViewText(ctx, text)
		return
	}
	ViewInPager(ctx, text, b.cfg.Getenv, b.cfg.Stdin, b.cfg.Stdout, b.cfg.Stderr, b.suspendSignals)
}

func (b *Broker) flushStdinTTY() {
	if f, ok := b.cfg.Stdin.(*os.File); ok && f != nil {
		FlushTTYInput(int(f.Fd()))
	}
}

func (b *Broker) nonFileLineChan() <-chan lineReadResult {
	b.lineReaderOnce.Do(func() {
		ch := make(chan lineReadResult, 1)
		b.lineReaderCh = ch
		go func() {
			defer close(ch)
			for {
				s, err := readLineFromReader(b.cfg.Stdin)
				ch <- lineReadResult{line: s, err: err}
				if err != nil {
					return
				}
			}
		}()
	})
	return b.lineReaderCh
}

func (b *Broker) hasPendingWakeEvents() bool {
	b.queueMu.Lock()
	hasQ := len(b.queue) > 0 || len(b.proxyQueue) > 0
	b.queueMu.Unlock()
	if hasQ {
		return true
	}
	b.logMu.Lock()
	hasL := len(b.logBuf) > 0
	b.logMu.Unlock()
	return hasL
}

func (b *Broker) readIdleOrWake(ctx context.Context) (string, bool, error) {
	if f, ok := b.cfg.Stdin.(*os.File); ok && f != nil && b.wakeR >= 0 {
		return b.pollReadLine(ctx, int(f.Fd()), true, nil)
	}
	// Non-file io.Reader fallback uses one persistent reader goroutine to avoid leaks.
	ch := b.nonFileLineChan()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if b.hasPendingWakeEvents() {
			return "", true, nil
		}
		select {
		case <-ctx.Done():
			return "", false, ctx.Err()
		case r, ok := <-ch:
			if !ok {
				return "", false, io.EOF
			}
			return r.line, false, r.err
		case <-ticker.C:
			if b.hasPendingWakeEvents() {
				return "", true, nil
			}
		}
	}
}

func (b *Broker) readLinePoll(ctx context.Context) (string, error) {
	return b.readLinePollCancel(ctx, nil)
}

func (b *Broker) readLinePollCancel(ctx context.Context, canceled *atomic.Bool) (string, error) {
	if f, ok := b.cfg.Stdin.(*os.File); ok && f != nil && b.wakeR >= 0 {
		line, _, err := b.pollReadLine(ctx, int(f.Fd()), false, canceled)
		return line, err
	}
	ch := b.nonFileLineChan()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if canceled != nil && canceled.Load() {
			return "", context.Canceled
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case r, ok := <-ch:
			if !ok {
				return "", io.EOF
			}
			return r.line, r.err
		case <-ticker.C:
			if canceled != nil && canceled.Load() {
				return "", context.Canceled
			}
		}
	}
}

func (b *Broker) pollReadLine(ctx context.Context, ttyFD int, wakeOnPipe bool, canceled *atomic.Bool) (string, bool, error) {
	var buf []byte
	one := make([]byte, 1)
	for {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		if canceled != nil && canceled.Load() {
			return "", false, context.Canceled
		}
		pfds := []unix.PollFd{
			{Fd: int32(ttyFD), Events: unix.POLLIN},
			{Fd: int32(b.wakeR), Events: unix.POLLIN},
		}
		n, err := unix.Poll(pfds, 100)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return "", false, err
		}
		if n == 0 {
			continue
		}
		if pfds[1].Revents&unix.POLLIN != 0 {
			b.drainWake()
			if wakeOnPipe && len(buf) == 0 {
				return "", true, nil
			}
			if canceled != nil && canceled.Load() {
				return "", false, context.Canceled
			}
		}
		if pfds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return string(buf), false, io.EOF
		}
		if pfds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
			rn, rErr := unix.Read(ttyFD, one)
			if rn > 0 {
				if one[0] == '\n' {
					return string(buf), false, nil
				}
				buf = append(buf, one[0])
				if len(buf) > 4096 {
					return string(buf), false, nil
				}
				continue
			}
			if rErr != nil {
				if errors.Is(rErr, unix.EINTR) {
					continue
				}
				if len(buf) > 0 && errors.Is(rErr, unix.EIO) {
					return string(buf), false, nil
				}
				return string(buf), false, rErr
			}
			if rn == 0 {
				if len(buf) > 0 {
					return string(buf), false, nil
				}
				return "", false, io.EOF
			}
		}
	}
}

func readLineFromReader(r io.Reader) (string, error) {
	var buf []byte
	one := make([]byte, 1)
	for {
		n, err := r.Read(one)
		if n > 0 {
			if one[0] == '\n' {
				return string(buf), nil
			}
			buf = append(buf, one[0])
		}
		if err != nil {
			if len(buf) > 0 && errors.Is(err, io.EOF) {
				return string(buf), nil
			}
			return string(buf), err
		}
	}
}

// EvaluateAndFormatPolicyTest runs offline policy evaluation for `agbox remote policy test`.
func EvaluateAndFormatPolicyTest(pol *remotepolicy.Policy, req remotepolicy.EvalInput) (remotepolicy.Decision, string) {
	dec := remotepolicy.Evaluate(pol, req, nil)
	var b strings.Builder
	fmt.Fprintf(&b, "action:        %s\n", dec.Action)
	if dec.RuleID != "" {
		fmt.Fprintf(&b, "rule_id:       %s\n", dec.RuleID)
	}
	if dec.RuleDescription != "" {
		fmt.Fprintf(&b, "description:   %s\n", dec.RuleDescription)
	}
	fmt.Fprintf(&b, "reason:        %s\n", dec.Reason)
	fmt.Fprintf(&b, "output_review: %v\n", dec.OutputReview)
	fmt.Fprintf(&b, "max_output:    %d\n", dec.MaxOutputBytes)
	fmt.Fprintf(&b, "max_timeout:   %ds\n", dec.MaxExecTimeoutSec)
	return dec, b.String()
}
