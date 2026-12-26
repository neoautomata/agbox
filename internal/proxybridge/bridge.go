package proxybridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"agbox/internal/config"
	"agbox/internal/mounttab"
	"agbox/internal/proxypolicy"
	"agbox/internal/remotebridge"
	"agbox/internal/remoteproto"
	"agbox/internal/tripwire"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

const (
	// GuestMountPath is the guest path where the proxy FUSE bridge mounts.
	GuestMountPath = "/home/agent/.agbox-proxy"

	// GuestInstructionsPath is the read-only guest instructions path inside the proxy bridge mount.
	GuestInstructionsPath = "/home/agent/.agbox-proxy/INSTRUCTIONS.md"

	// GuestClientName is the argv[0] basename routed to proxyclient.RunMain.
	GuestClientName = "agbox-proxy"

	// GuestSubcommandName is the hidden subcommand routed to proxyclient.RunMain.
	GuestSubcommandName = "__guest-proxy"

	// DefaultGuestListenAddr is the guest loopback address for HTTP/HTTPS proxy clients.
	DefaultGuestListenAddr = "127.0.0.1:18080"

	// DefaultGuestProxyURL is the HTTP_PROXY / HTTPS_PROXY / AGBOX_PROXY_URL value inside the guest.
	DefaultGuestProxyURL = "http://" + DefaultGuestListenAddr

	proxyStatusQueryTimeout = 2 * time.Second
	proxyStatusQueryMax     = 8 * 1024
	proxyControlMaxFrame    = 16 * 1024 * 1024
	proxyDaemonStartTimeout = 5 * time.Second
	proxyErrLogTailMax      = 4 * 1024
	muxVirtualSize          = 1 << 30
)

// InstructionsMarkdown defines the read-only guest INSTRUCTIONS.md content.
// The host merges this text into AGENTS.md for sandboxes with the proxy enabled.
const InstructionsMarkdown = `# Host HTTP/HTTPS Proxy (agbox-proxy)

Use ` + "`AGBOX_PROXY_URL`" + ` (` + "`http://127.0.0.1:18080`" + `) to route HTTP and HTTPS requests through host policy and review.

## Rules

- In proxy-only sandboxes, ` + "`agbox`" + ` sets ` + "`HTTP_PROXY`" + ` and ` + "`HTTPS_PROXY`" + ` to ` + "`http://127.0.0.1:18080`" + `.
- When direct network access is active, ` + "`agbox`" + ` leaves ` + "`HTTP_PROXY`" + ` and ` + "`HTTPS_PROXY`" + ` unset by default.
- To route a command through the proxy, pass ` + "`--proxy \"$AGBOX_PROXY_URL\"`" + ` to ` + "`curl`" + ` or set ` + "`HTTPS_PROXY=\"$AGBOX_PROXY_URL\"`" + ` and ` + "`HTTP_PROXY=\"$AGBOX_PROXY_URL\"`" + `.
- The system trust store and CA variables (` + "`SSL_CERT_FILE`" + `, ` + "`REQUESTS_CA_BUNDLE`" + `, ` + "`CURL_CA_BUNDLE`" + `, ` + "`GIT_SSL_CAINFO`" + `, ` + "`NODE_EXTRA_CA_CERTS`" + `) already trust the proxy CA.
- Proxy requests can wait for human review on the host. Set client and command timeouts to at least 120 seconds.
- HTTP 403 (` + "`agbox-proxy: request denied`" + ` or ` + "`agbox-proxy: response denied`" + `) means host policy or the operator denied the traffic, or no reviewer attached.
- Do not retry a denied proxy request automatically. Ask the user instead.
- The proxy rejects protocol upgrades (such as WebSockets) and does not follow redirects automatically.
`

// Options configures one proxy bridge daemon instance.
type Options struct {
	MountPoint         string
	SockPath           string
	PolicyPath         string
	NetMode            string
	GuestUID           uint32
	GuestGID           uint32
	SelfExePath        string
	UpstreamRootCAs    *x509.CertPool
	LookupIP           func(ctx context.Context, host string) ([]netip.Addr, error)
	CredentialBindings []CredentialBinding
	TripwireTokens     []string
	TripwireAlertPath  string
	OnTripwire         func(location string)
}

// DaemonInfo identifies a running proxy bridge background process.
type DaemonInfo struct {
	PID      int
	MountDir string
	SockPath string
	ErrFile  string
}

type brokerSession struct {
	conn     *net.UnixConn
	sendCh   chan *remoteproto.ProxyBridgeMessage
	closeCh  chan struct{}
	closeOne sync.Once
}

func (s *brokerSession) enqueue(msg *remoteproto.ProxyBridgeMessage) bool {
	select {
	case <-s.closeCh:
		return false
	default:
	}
	select {
	case s.sendCh <- msg:
		return true
	case <-s.closeCh:
		return false
	default:
		return false
	}
}

func (s *brokerSession) close() {
	s.closeOne.Do(func() {
		close(s.closeCh)
		// Ignore close error on broker session teardown.
		_ = s.conn.Close()
	})
}

type pendingAsk struct {
	reqID   string
	ask     *remoteproto.ProxyAskPayload
	sent    bool
	replyCh chan *remoteproto.ProxyDecisionPayload
}

type pendingPrivateIP struct {
	reqID   string
	replyCh chan struct {
		allow   bool
		session bool
	}
}

type pendingRespReview struct {
	reqID   string
	replyCh chan *remoteproto.ProxyResponseDecisionPayload
}

type activeProxyStream struct {
	id        uint64
	scheme    string
	canonHost string
	port      int
	closeFn   func()
}

// Bridge owns the in-memory proxy FUSE filesystem, multiplexed stream engine,
// ephemeral CA, policy reloader, and proxy.sock control server.
type Bridge struct {
	opts     Options
	ca       *EphemeralCA
	reloader *proxypolicy.Reloader
	credSwap *CredentialSwapper
	tripwire *tripwire.Matcher

	exeFile *os.File
	exeSize uint64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	listener  *net.UnixListener
	sockDev   uint64
	sockIno   uint64
	hasSockID bool
	server    *fuse.Server
	closeOnce sync.Once
	fuseExit  atomic.Bool
	locked    atomic.Bool

	reqSeq    atomic.Uint64
	streamSeq atomic.Uint64

	mu            sync.Mutex
	broker        *brokerSession
	sessionRules  []proxypolicy.SessionRule
	confirmedIPs  map[string]bool
	pendingAsks   map[string]*pendingAsk
	pendingPrivs  map[string]*pendingPrivateIP
	pendingRevs   map[string]*pendingRespReview
	activeStreams map[uint64]*activeProxyStream

	muxMu      sync.Mutex
	mux        *MuxSession
	txOpen     bool
	rxOpen     bool
	muxAcceptW sync.WaitGroup

	dnsMu    sync.Mutex
	dnsCache map[string]dnsCacheEntry

	upMu         sync.Mutex
	upTransports map[upstreamTransportKey]*http.Transport
	upOrder      []upstreamTransportKey
}

type dnsCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

type upstreamTransportKey struct {
	canonHost         string
	dialIP            string
	port              int
	respHeaderTimeout time.Duration
}

const (
	dnsCacheTTL         = 15 * time.Second
	dnsCacheMaxEntries  = 256
	upstreamPoolMaxKeys = 64
)

// NewBridge constructs a proxy bridge daemon without mounting FUSE yet.
func NewBridge(opts Options) (*Bridge, error) {
	if opts.GuestUID == 0 {
		opts.GuestUID = 1000
	}
	if opts.GuestGID == 0 {
		opts.GuestGID = 1000
	}
	ca, err := NewEphemeralCA()
	if err != nil {
		return nil, err
	}
	rel, _, err := proxypolicy.NewReloader(opts.PolicyPath, false)
	if err != nil {
		return nil, fmt.Errorf("load proxy policy: %w", err)
	}
	credSwap, err := NewCredentialSwapper(opts.CredentialBindings)
	if err != nil {
		return nil, fmt.Errorf("init credential swaps: %w", err)
	}
	twTokens := opts.TripwireTokens
	if len(twTokens) == 0 && opts.SockPath != "" {
		// Automatically load host tripwire tokens from DATA_DIR when present.
		candidate := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(opts.SockPath))), tripwire.TokensFileName)
		if loaded, lErr := tripwire.LoadTokensFile(candidate); lErr == nil && len(loaded) > 0 {
			twTokens = loaded
		}
	}
	twMatcher := tripwire.NewMatcher(twTokens)

	var exeFile *os.File
	var exeSize uint64
	if opts.SelfExePath != "" {
		f, size, err := openStaticExe(opts.SelfExePath)
		if err != nil {
			return nil, err
		}
		exeFile = f
		exeSize = size
	}

	ctx, cancel := context.WithCancel(context.Background())
	b := &Bridge{
		opts:          opts,
		ca:            ca,
		reloader:      rel,
		credSwap:      credSwap,
		tripwire:      twMatcher,
		exeFile:       exeFile,
		exeSize:       exeSize,
		ctx:           ctx,
		cancel:        cancel,
		confirmedIPs:  make(map[string]bool),
		pendingAsks:   make(map[string]*pendingAsk),
		pendingPrivs:  make(map[string]*pendingPrivateIP),
		pendingRevs:   make(map[string]*pendingRespReview),
		activeStreams: make(map[uint64]*activeProxyStream),
		dnsCache:      make(map[string]dnsCacheEntry),
		upTransports:  make(map[upstreamTransportKey]*http.Transport),
	}
	b.resetMuxLocked(nil)
	return b, nil
}

func openStaticExe(path string) (*os.File, uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("open static binary %s: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		// Ignore close error because stat already failed.
		_ = f.Close()
		return nil, 0, fmt.Errorf("stat static binary %s: %w", path, err)
	}
	if err := remotebridge.CheckStaticELF(f); err != nil {
		// Ignore close error because static ELF check already failed.
		_ = f.Close()
		return nil, 0, fmt.Errorf("proxy guest binary must be statically linked: %w", err)
	}
	return f, uint64(info.Size()), nil
}

func (b *Bridge) baseCtx() context.Context {
	return b.ctx
}

func (b *Bridge) nextReqID() string {
	n := b.reqSeq.Add(1)
	return fmt.Sprintf("preq-%06d", n)
}

// EphemeralCA returns the sandbox's ephemeral CA (for testing and guest setup).
func (b *Bridge) EphemeralCA() *EphemeralCA {
	return b.ca
}

// ServeConn handles one proxy TCP/mux connection directly (useful for tests and mux accept loop).
func (b *Bridge) ServeConn(conn net.Conn) {
	b.handleProxyConn(conn)
}

func (b *Bridge) lookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	if b.opts.LookupIP != nil {
		return b.opts.LookupIP(ctx, host)
	}
	now := time.Now()
	b.dnsMu.Lock()
	if entry, ok := b.dnsCache[host]; ok && now.Before(entry.expiresAt) {
		out := make([]netip.Addr, len(entry.addrs))
		copy(out, entry.addrs)
		b.dnsMu.Unlock()
		return out, nil
	}
	b.dnsMu.Unlock()

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip.IP); ok {
			out = append(out, addr.Unmap())
		}
	}
	if len(out) > 0 {
		cached := make([]netip.Addr, len(out))
		copy(cached, out)
		b.dnsMu.Lock()
		if len(b.dnsCache) >= dnsCacheMaxEntries {
			for k, v := range b.dnsCache {
				if now.After(v.expiresAt) {
					delete(b.dnsCache, k)
				}
			}
			if len(b.dnsCache) >= dnsCacheMaxEntries {
				b.dnsCache = make(map[string]dnsCacheEntry)
			}
		}
		b.dnsCache[host] = dnsCacheEntry{
			addrs:     cached,
			expiresAt: now.Add(dnsCacheTTL),
		}
		b.dnsMu.Unlock()
	}
	return out, nil
}

func (b *Bridge) getUpstreamTransport(canonHost string, dialIP netip.Addr, port int, respHeaderTimeout time.Duration) *http.Transport {
	key := upstreamTransportKey{
		canonHost:         canonHost,
		dialIP:            dialIP.String(),
		port:              port,
		respHeaderTimeout: respHeaderTimeout,
	}
	b.upMu.Lock()
	defer b.upMu.Unlock()
	if tr, ok := b.upTransports[key]; ok {
		return tr
	}
	if len(b.upOrder) >= upstreamPoolMaxKeys {
		evictKey := b.upOrder[0]
		b.upOrder = b.upOrder[1:]
		if old, ok := b.upTransports[evictKey]; ok {
			delete(b.upTransports, evictKey)
			old.CloseIdleConnections()
		}
	}
	dialAddr := net.JoinHostPort(key.dialIP, strconv.Itoa(port))
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", dialAddr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: canonHost,
			RootCAs:    b.opts.UpstreamRootCAs,
		},
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
	}
	b.upTransports[key] = tr
	b.upOrder = append(b.upOrder, key)
	return tr
}

func (b *Bridge) closeUpstreamTransports() {
	b.upMu.Lock()
	transports := make([]*http.Transport, 0, len(b.upTransports))
	for _, tr := range b.upTransports {
		transports = append(transports, tr)
	}
	b.upTransports = make(map[upstreamTransportKey]*http.Transport)
	b.upOrder = nil
	b.upMu.Unlock()
	for _, tr := range transports {
		tr.CloseIdleConnections()
	}
}

func (b *Bridge) registerActiveStream(scheme, canonHost string, port int, closeFn func()) uint64 {
	b.mu.Lock()
	if b.locked.Load() {
		b.mu.Unlock()
		if closeFn != nil {
			closeFn()
		}
		return 0
	}
	id := b.streamSeq.Add(1)
	b.activeStreams[id] = &activeProxyStream{
		id:        id,
		scheme:    scheme,
		canonHost: canonHost,
		port:      port,
		closeFn:   closeFn,
	}
	b.mu.Unlock()
	return id
}

func (b *Bridge) unregisterActiveStream(id uint64) {
	if id == 0 {
		return
	}
	b.mu.Lock()
	delete(b.activeStreams, id)
	b.mu.Unlock()
}

// SetLocked toggles emergency egress lockdown.
// When locked, the bridge denies all proxy traffic immediately and closes all active streams.
func (b *Bridge) SetLocked(locked bool) {
	b.locked.Store(locked)
	if locked {
		b.mu.Lock()
		b.denyAllPendingLocked()
		toClose := make([]func(), 0, len(b.activeStreams))
		for id, st := range b.activeStreams {
			if st.closeFn != nil {
				toClose = append(toClose, st.closeFn)
			}
			delete(b.activeStreams, id)
		}
		b.mu.Unlock()
		for _, fn := range toClose {
			fn()
		}
		b.closeUpstreamTransports()
	}
}

func (b *Bridge) recordTripwireAlert(location string) {
	b.locked.Store(true)
	alertPath := b.opts.TripwireAlertPath
	if alertPath == "" && b.opts.SockPath != "" {
		alertPath = filepath.Join(filepath.Dir(b.opts.SockPath), "tripwire.alert")
	}
	if alertPath != "" {
		msg := fmt.Sprintf("time=%s location=%s\n", time.Now().UTC().Format(time.RFC3339), location)
		// Ignore alert file write error because lockdown and the callback still run.
		_ = writeRegularNoFollow(alertPath, []byte(msg), 0o600)
	}
	if b.opts.OnTripwire != nil {
		b.opts.OnTripwire(location)
	}
}

func (b *Bridge) triggerTripwire(location string) {
	b.recordTripwireAlert(location)
	b.SetLocked(true)
}

func (b *Bridge) findRequestTripwire(method, canonHost, rawPath, rawQuery string, hdr http.Header, body []byte) (string, bool) {
	if b.tripwire == nil || b.tripwire.Count() == 0 {
		return "", false
	}
	if _, hit := b.tripwire.FindString(rawPath); hit {
		return fmt.Sprintf("proxy request path %s %s", method, canonHost), true
	}
	if _, hit := b.tripwire.FindString(rawQuery); hit {
		return fmt.Sprintf("proxy request query %s %s", method, canonHost), true
	}
	for k, vals := range hdr {
		if _, hit := b.tripwire.FindString(k); hit {
			return fmt.Sprintf("proxy request header %s %s", method, canonHost), true
		}
		for _, v := range vals {
			if _, hit := b.tripwire.FindString(v); hit {
				return fmt.Sprintf("proxy request header %s %s", method, canonHost), true
			}
		}
	}
	if _, hit := b.tripwire.FindBytes(body); hit {
		return fmt.Sprintf("proxy request body %s %s", method, canonHost), true
	}
	return "", false
}

func (b *Bridge) scanRequestTripwire(method, canonHost, rawPath, rawQuery string, hdr http.Header, body []byte) bool {
	if loc, hit := b.findRequestTripwire(method, canonHost, rawPath, rawQuery, hdr, body); hit {
		b.triggerTripwire(loc)
		return true
	}
	return false
}

// IsLocked reports whether egress lockdown is active.
func (b *Bridge) IsLocked() bool {
	return b.locked.Load()
}

// RevokeDisallowedStreams re-checks the current policy and closes active streams
// that the updated policy or lockdown now denies. It returns the closed count.
func (b *Bridge) RevokeDisallowedStreams() int {
	b.reloader.CheckReload()
	// Ignore reloader error because denyAll already reflects any load failure.
	p, denyAll, _ := b.reloader.Current()
	if b.locked.Load() {
		denyAll = true
	}
	b.mu.Lock()
	sess := make([]proxypolicy.SessionRule, len(b.sessionRules))
	copy(sess, b.sessionRules)
	b.mu.Unlock()
	return b.revokeDisallowedStreams(p, denyAll, sess)
}

func (b *Bridge) revokeDisallowedStreams(p *proxypolicy.Policy, denyAll bool, sess []proxypolicy.SessionRule) int {
	b.mu.Lock()
	var toClose []func()
	for id, st := range b.activeStreams {
		disallowed := denyAll
		if !disallowed {
			if st.scheme == "https" {
				dec := proxypolicy.EvaluateConnect(p, st.canonHost, st.port, sess)
				if dec.Action == proxypolicy.ActionDeny {
					disallowed = true
				}
			} else {
				dec := proxypolicy.Evaluate(p, proxypolicy.EvalInput{
					Scheme: st.scheme,
					Method: http.MethodGet,
					Host:   st.canonHost,
					Port:   st.port,
					Path:   "/",
				}, sess)
				if dec.Action == proxypolicy.ActionDeny {
					disallowed = true
				}
			}
		}
		if disallowed {
			if st.closeFn != nil {
				toClose = append(toClose, st.closeFn)
			}
			delete(b.activeStreams, id)
		}
	}
	b.mu.Unlock()
	for _, fn := range toClose {
		fn()
	}
	if len(toClose) > 0 {
		b.closeUpstreamTransports()
	}
	return len(toClose)
}

func (b *Bridge) snapshotPolicyAndSession() (*proxypolicy.Policy, bool, []proxypolicy.SessionRule) {
	b.reloader.CheckReload()
	// Ignore reloader warning slice because Status reports policy warnings separately.
	p, denyAll, _ := b.reloader.Current()
	if b.locked.Load() {
		denyAll = true
	}
	b.mu.Lock()
	sess := make([]proxypolicy.SessionRule, len(b.sessionRules))
	copy(sess, b.sessionRules)
	b.mu.Unlock()
	return p, denyAll, sess
}

func (b *Bridge) snapshotConfirmedIPs() map[string]bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make(map[string]bool, len(b.confirmedIPs))
	for k, v := range b.confirmedIPs {
		cp[k] = v
	}
	return cp
}

func (b *Bridge) addConfirmedIP(ip string) {
	b.mu.Lock()
	b.confirmedIPs[ip] = true
	b.mu.Unlock()
}

// Status returns the current live status of the proxy bridge.
func (b *Bridge) Status() remoteproto.ProxyStatus {
	res := b.reloader.CheckReload()
	b.mu.Lock()
	attached := b.broker != nil
	pending := len(b.pendingAsks) + len(b.pendingPrivs) + len(b.pendingRevs)
	allows, denies := 0, 0
	for _, sr := range b.sessionRules {
		switch sr.Action {
		case proxypolicy.ActionAllow:
			allows++
		case proxypolicy.ActionDeny:
			denies++
		}
	}
	b.mu.Unlock()

	b.muxMu.Lock()
	activeStreams := 0
	if b.mux != nil {
		activeStreams = b.mux.ActiveStreamCount()
	}
	b.muxMu.Unlock()

	return remoteproto.ProxyStatus{
		Attached:       attached,
		PolicyPath:     b.reloader.Path(),
		PolicyHashHex:  b.reloader.HashHex(),
		PolicyDenyAll:  res.DenyAll,
		PolicyRuleCnt:  res.RuleCount,
		NetMode:        b.opts.NetMode,
		Pending:        pending,
		ActiveStreams:  activeStreams,
		SessionAllows:  allows,
		SessionDenies:  denies,
		PolicyWarnings: len(res.Warnings),
		Locked:         b.locked.Load(),
		CredSwapCount:  b.credSwap.Count(),
	}
}

func (b *Bridge) askBrokerPhase1(ctx context.Context, p *proxypolicy.Policy, evalIn proxypolicy.EvalInput, dec proxypolicy.Decision, hdr http.Header, body []byte) (*remoteproto.ProxyDecisionPayload, bool) {
	reqID := b.nextReqID()
	preview := body
	truncated := false
	if len(preview) > proxyMaxAskPreview {
		preview = preview[:proxyMaxAskPreview]
		truncated = true
	}
	payload := &remoteproto.ProxyAskPayload{
		ReqID:           reqID,
		Scheme:          evalIn.Scheme,
		Method:          evalIn.Method,
		Host:            evalIn.Host,
		Port:            evalIn.Port,
		Path:            evalIn.Path,
		RawQuery:        evalIn.RawQuery,
		Headers:         cloneHeaders(hdr),
		BodySize:        len(body),
		BodyPreviewB64:  base64.StdEncoding.EncodeToString(preview),
		BodyTruncated:   truncated,
		MatchedRuleID:   dec.RuleID,
		MatchedReason:   dec.Reason,
		ExplicitAskRule: dec.ExplicitAskRule,
		ReviewRequired:  dec.ReviewResponse,
		PolicyPath:      b.reloader.Path(),
		PolicyHashHex:   b.reloader.HashHex(),
	}

	pa := &pendingAsk{
		reqID:   reqID,
		ask:     payload,
		replyCh: make(chan *remoteproto.ProxyDecisionPayload, 1),
	}

	b.mu.Lock()
	if len(b.pendingAsks) >= proxyMaxPendingAsks {
		b.mu.Unlock()
		return nil, false
	}
	b.pendingAsks[reqID] = pa
	sess := b.broker
	if sess != nil {
		if sess.enqueue(&remoteproto.ProxyBridgeMessage{Op: "ask", ReqID: reqID, Ask: payload}) {
			pa.sent = true
		}
	}
	sent := pa.sent
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.pendingAsks, reqID)
		b.mu.Unlock()
	}()

	// Cold-start detach hold: wait up to detach_hold_sec for a reviewer to attach if none is attached yet.
	if !sent {
		holdSec := p.Limits.DetachHoldSec
		if holdSec <= 0 {
			holdSec = proxypolicy.DefaultDetachHoldSec
		}
		holdTimer := time.NewTimer(time.Duration(holdSec) * time.Second)
		defer holdTimer.Stop()
		for {
			select {
			case reply := <-pa.replyCh:
				return reply, reply != nil
			case <-ctx.Done():
				return nil, false
			case <-holdTimer.C:
				b.mu.Lock()
				sent := pa.sent
				b.mu.Unlock()
				if !sent {
					return nil, false
				}
				// Broker attached during hold. Now wait for broker reply.
				goto waitReply
			}
		}
	}

waitReply:
	select {
	case reply := <-pa.replyCh:
		return reply, reply != nil
	case <-ctx.Done():
		return nil, false
	}
}

func (b *Bridge) askBrokerPrivateIP(ctx context.Context, payload *remoteproto.ProxyPrivateIPConfirmPayload) (bool, bool) {
	pp := &pendingPrivateIP{
		reqID: payload.ReqID,
		replyCh: make(chan struct {
			allow   bool
			session bool
		}, 1),
	}
	b.mu.Lock()
	sess := b.broker
	if sess == nil {
		b.mu.Unlock()
		return false, false
	}
	b.pendingPrivs[payload.ReqID] = pp
	ok := sess.enqueue(&remoteproto.ProxyBridgeMessage{
		Op:               "private_ip_confirm",
		ReqID:            payload.ReqID,
		PrivateIPConfirm: payload,
	})
	if !ok {
		delete(b.pendingPrivs, payload.ReqID)
	}
	b.mu.Unlock()
	if !ok {
		return false, false
	}

	defer func() {
		b.mu.Lock()
		delete(b.pendingPrivs, payload.ReqID)
		b.mu.Unlock()
	}()

	select {
	case res := <-pp.replyCh:
		return res.allow, res.session
	case <-ctx.Done():
		return false, false
	}
}

func (b *Bridge) askBrokerPhase2(ctx context.Context, payload *remoteproto.ProxyResponseReviewPayload) (*remoteproto.ProxyResponseDecisionPayload, bool) {
	pr := &pendingRespReview{
		reqID:   payload.ReqID,
		replyCh: make(chan *remoteproto.ProxyResponseDecisionPayload, 1),
	}
	b.mu.Lock()
	sess := b.broker
	if sess == nil {
		b.mu.Unlock()
		return nil, false
	}
	b.pendingRevs[payload.ReqID] = pr
	ok := sess.enqueue(&remoteproto.ProxyBridgeMessage{
		Op:             "resp_review",
		ReqID:          payload.ReqID,
		ResponseReview: payload,
	})
	if !ok {
		delete(b.pendingRevs, payload.ReqID)
	}
	b.mu.Unlock()
	if !ok {
		return nil, false
	}

	defer func() {
		b.mu.Lock()
		delete(b.pendingRevs, payload.ReqID)
		b.mu.Unlock()
	}()

	select {
	case reply := <-pr.replyCh:
		return reply, reply != nil
	case <-ctx.Done():
		return nil, false
	}
}

func (b *Bridge) flushHeldAsksLocked(sess *brokerSession) {
	for _, pa := range b.pendingAsks {
		if pa.sent {
			continue
		}
		if sess.enqueue(&remoteproto.ProxyBridgeMessage{Op: "ask", ReqID: pa.reqID, Ask: pa.ask}) {
			pa.sent = true
		}
	}
}

func (b *Bridge) denyAllPendingLocked() {
	for id, pa := range b.pendingAsks {
		select {
		case pa.replyCh <- &remoteproto.ProxyDecisionPayload{ReqID: id, Allow: false}:
		default:
		}
		delete(b.pendingAsks, id)
	}
	for id, pp := range b.pendingPrivs {
		select {
		case pp.replyCh <- struct {
			allow   bool
			session bool
		}{allow: false, session: false}:
		default:
		}
		delete(b.pendingPrivs, id)
	}
	for id, pr := range b.pendingRevs {
		select {
		case pr.replyCh <- &remoteproto.ProxyResponseDecisionPayload{ReqID: id, Approve: false}:
		default:
		}
		delete(b.pendingRevs, id)
	}
}

// StartControlSocket starts the proxy.sock Unix domain control listener.
func (b *Bridge) StartControlSocket() error {
	sockDir := filepath.Dir(b.opts.SockPath)
	if err := config.EnsurePrivateDir(sockDir); err != nil {
		return fmt.Errorf("prepare proxy socket dir: %w", err)
	}
	if info, err := os.Lstat(b.opts.SockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing non-socket path at %s", b.opts.SockPath)
		}
		if err := os.Remove(b.opts.SockPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale proxy socket %s: %w", b.opts.SockPath, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat proxy socket %s: %w", b.opts.SockPath, err)
	}
	addr, err := net.ResolveUnixAddr("unix", b.opts.SockPath)
	if err != nil {
		return fmt.Errorf("resolve proxy socket %s: %w", b.opts.SockPath, err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", b.opts.SockPath, err)
	}
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(b.opts.SockPath, 0o600); err != nil {
		// Ignore cleanup errors because chmod already failed.
		_ = ln.Close()
		// Ignore cleanup errors because chmod already failed.
		_ = os.Remove(b.opts.SockPath)
		return fmt.Errorf("chmod %s: %w", b.opts.SockPath, err)
	}
	if info, err := os.Lstat(b.opts.SockPath); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			b.sockDev = uint64(st.Dev)
			b.sockIno = st.Ino
			b.hasSockID = true
		}
	}
	b.listener = ln
	b.wg.Add(1)
	go b.acceptControlLoop(ln)
	return nil
}

func (b *Bridge) acceptControlLoop(ln *net.UnixListener) {
	defer b.wg.Done()
	wantUID := os.Geteuid()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			select {
			case <-b.ctx.Done():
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
		// Ignore close error on control connection teardown.
		_ = conn.Close()
	}()
	if err := remotebridge.VerifyUnixSocketOwner("", conn, wantUID); err != nil {
		return
	}
	if err := conn.SetReadDeadline(time.Now().Add(proxyStatusQueryTimeout)); err != nil {
		return
	}
	typ, payload, _, err := remoteproto.ReadFrame(conn, proxyStatusQueryMax)
	if err != nil || typ != "proxy" {
		return
	}
	var msg remoteproto.ProxyBridgeMessage
	if err := remoteproto.DecodeStrict(payload, &msg); err != nil {
		return
	}

	switch msg.Op {
	case "status":
		st := b.Status()
		// Ignore deadline and write errors because this one-shot status connection closes immediately.
		_ = conn.SetWriteDeadline(time.Now().Add(proxyStatusQueryTimeout))
		// Ignore write error because the peer closes after reading the status frame.
		_, _ = remoteproto.WriteFrame(conn, "proxy_status", st, proxyStatusQueryMax)
		return

	case "lock":
		b.SetLocked(true)
		st := b.Status()
		// Ignore deadline error because this one-shot control connection closes immediately.
		_ = conn.SetWriteDeadline(time.Now().Add(proxyStatusQueryTimeout))
		// Ignore write error because the peer closes after reading the status frame.
		_, _ = remoteproto.WriteFrame(conn, "proxy_status", st, proxyStatusQueryMax)
		return

	case "unlock":
		b.SetLocked(false)
		st := b.Status()
		// Ignore deadline error because this one-shot control connection closes immediately.
		_ = conn.SetWriteDeadline(time.Now().Add(proxyStatusQueryTimeout))
		// Ignore write error because the peer closes after reading the status frame.
		_, _ = remoteproto.WriteFrame(conn, "proxy_status", st, proxyStatusQueryMax)
		return

	case "reload":
		b.RevokeDisallowedStreams()
		st := b.Status()
		// Ignore deadline error because this one-shot control connection closes immediately.
		_ = conn.SetWriteDeadline(time.Now().Add(proxyStatusQueryTimeout))
		// Ignore write error because the peer closes after reading the status frame.
		_, _ = remoteproto.WriteFrame(conn, "proxy_status", st, proxyStatusQueryMax)
		return

	case "attach":
		// Ignore deadline reset error because later stream reads surface any closed connection.
		_ = conn.SetReadDeadline(time.Time{})
		sess := &brokerSession{
			conn:    conn,
			sendCh:  make(chan *remoteproto.ProxyBridgeMessage, 64),
			closeCh: make(chan struct{}),
		}
		res := b.reloader.CheckReload()
		b.muxMu.Lock()
		activeStreams := 0
		if b.mux != nil {
			activeStreams = b.mux.ActiveStreamCount()
		}
		b.muxMu.Unlock()

		b.mu.Lock()
		if b.broker != nil {
			b.mu.Unlock()
			// Ignore deadline error because the rejection frame is best-effort before closing.
			_ = conn.SetWriteDeadline(time.Now().Add(proxyStatusQueryTimeout))
			// Ignore write error because the connection closes immediately after rejecting attach.
			_, _ = remoteproto.WriteFrame(conn, "proxy", &remoteproto.ProxyBridgeMessage{
				Op:    "attach_err",
				Error: "another reviewer is already attached to this proxy",
			}, proxyStatusQueryMax)
			return
		}
		b.broker = sess
		st := b.StatusLockedNoReloader()
		b.mu.Unlock()
		st.PolicyDenyAll = res.DenyAll
		st.PolicyRuleCnt = res.RuleCount
		st.ActiveStreams = activeStreams
		st.PolicyWarnings = len(res.Warnings)

		// Ignore deadline error because WriteFrame checks and returns any connection error.
		_ = conn.SetWriteDeadline(time.Now().Add(proxyStatusQueryTimeout))
		if _, err := remoteproto.WriteFrame(conn, "proxy", &remoteproto.ProxyBridgeMessage{
			Op:     "attach_ok",
			Status: &st,
		}, proxyStatusQueryMax); err != nil {
			b.detachBroker(sess)
			return
		}
		// Ignore deadline reset error because serveBrokerStream sets per-write deadlines.
		_ = conn.SetWriteDeadline(time.Time{})

		b.mu.Lock()
		if b.broker == sess {
			b.flushHeldAsksLocked(sess)
		}
		b.mu.Unlock()

		b.serveBrokerStream(sess)
		b.detachBroker(sess)
	}
}

// StatusLockedNoReloader builds a ProxyStatus snapshot when b.mu is already held.
func (b *Bridge) StatusLockedNoReloader() remoteproto.ProxyStatus {
	allows, denies := 0, 0
	for _, sr := range b.sessionRules {
		switch sr.Action {
		case proxypolicy.ActionAllow:
			allows++
		case proxypolicy.ActionDeny:
			denies++
		}
	}
	return remoteproto.ProxyStatus{
		Attached:      b.broker != nil,
		PolicyPath:    b.reloader.Path(),
		PolicyHashHex: b.reloader.HashHex(),
		NetMode:       b.opts.NetMode,
		Pending:       len(b.pendingAsks) + len(b.pendingPrivs) + len(b.pendingRevs),
		SessionAllows: allows,
		SessionDenies: denies,
		Locked:        b.locked.Load(),
		CredSwapCount: b.credSwap.Count(),
	}
}

func (b *Bridge) detachBroker(sess *brokerSession) {
	b.mu.Lock()
	if b.broker == sess {
		b.broker = nil
		b.denyAllPendingLocked()
	}
	b.mu.Unlock()
	sess.close()
}

func (b *Bridge) serveBrokerStream(sess *brokerSession) {
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-sess.closeCh:
				return
			case msg := <-sess.sendCh:
				// Ignore deadline error because WriteFrame surfaces any connection failure.
				_ = sess.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := remoteproto.WriteFrame(sess.conn, "proxy", msg, proxyControlMaxFrame); err != nil {
					sess.close()
					return
				}
			}
		}
	}()

	for {
		typ, payload, _, err := remoteproto.ReadFrame(sess.conn, proxyControlMaxFrame)
		if err != nil {
			sess.close()
			<-writerDone
			return
		}
		if typ != "proxy" {
			sess.close()
			<-writerDone
			return
		}
		var msg remoteproto.ProxyBridgeMessage
		if err := remoteproto.DecodeStrict(payload, &msg); err != nil {
			sess.close()
			<-writerDone
			return
		}
		b.handleBrokerMessage(&msg)
	}
}

func (b *Bridge) handleBrokerMessage(msg *remoteproto.ProxyBridgeMessage) {
	switch msg.Op {
	case "decision":
		if msg.Decision == nil {
			return
		}
		b.mu.Lock()
		pa, ok := b.pendingAsks[msg.Decision.ReqID]
		if ok {
			select {
			case pa.replyCh <- msg.Decision:
			default:
			}
		}
		b.mu.Unlock()

	case "private_ip_decision":
		if msg.Decision == nil {
			return
		}
		b.mu.Lock()
		pp, ok := b.pendingPrivs[msg.Decision.ReqID]
		if ok {
			select {
			case pp.replyCh <- struct {
				allow   bool
				session bool
			}{allow: msg.Decision.Allow, session: msg.Decision.Reason == "session"}:
			default:
			}
		}
		b.mu.Unlock()

	case "resp_decision":
		if msg.ResponseDecision == nil {
			return
		}
		b.mu.Lock()
		pr, ok := b.pendingRevs[msg.ResponseDecision.ReqID]
		if ok {
			select {
			case pr.replyCh <- msg.ResponseDecision:
			default:
			}
		}
		b.mu.Unlock()

	case "session_rule":
		if msg.SessionRule == nil {
			return
		}
		b.mu.Lock()
		switch msg.SessionRule.Action {
		case "clear":
			b.sessionRules = nil
			b.confirmedIPs = make(map[string]bool)
		case "allow":
			b.sessionRules = append(b.sessionRules, proxypolicy.SessionRule{
				Action:     proxypolicy.ActionAllow,
				Scheme:     msg.SessionRule.Scheme,
				Host:       msg.SessionRule.Host,
				Port:       msg.SessionRule.Port,
				Method:     msg.SessionRule.Method,
				PathPrefix: msg.SessionRule.PathPrefix,
			})
			if msg.SessionRule.AllowIP != "" {
				b.confirmedIPs[msg.SessionRule.AllowIP] = true
			}
		case "deny":
			b.sessionRules = append(b.sessionRules, proxypolicy.SessionRule{
				Action:     proxypolicy.ActionDeny,
				Scheme:     msg.SessionRule.Scheme,
				Host:       msg.SessionRule.Host,
				Port:       msg.SessionRule.Port,
				Method:     msg.SessionRule.Method,
				PathPrefix: msg.SessionRule.PathPrefix,
			})
		}
		b.mu.Unlock()
	}
}

// Wait blocks until the FUSE server exits.
func (b *Bridge) Wait() {
	if b.server != nil {
		b.server.Wait()
		b.fuseExit.Store(true)
	}
}

// Close shuts down the FUSE mount, mux session, control socket, and pinned binary FD.
func (b *Bridge) Close() {
	b.closeOnce.Do(func() {
		b.cancel()
		if b.listener != nil {
			// Ignore close error during bridge shutdown.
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
		b.muxMu.Lock()
		if b.mux != nil {
			b.mux.Close()
			b.mux = nil
		}
		b.muxMu.Unlock()
		if b.server != nil && !b.fuseExit.Load() {
			// Ignore unmount error because the mount may already be detached on shutdown.
			_ = b.server.Unmount()
		}
		if b.opts.SockPath != "" {
			if info, err := os.Lstat(b.opts.SockPath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode()&os.ModeSocket != 0 {
				shouldRemove := !b.hasSockID
				if b.hasSockID {
					if st, ok := info.Sys().(*syscall.Stat_t); ok && uint64(st.Dev) == b.sockDev && st.Ino == b.sockIno {
						shouldRemove = true
					}
				}
				if shouldRemove {
					// Ignore remove error because the socket path may already be removed.
					_ = os.Remove(b.opts.SockPath)
				}
			}
		}
		if b.exeFile != nil {
			// Ignore close error on pinned executable teardown.
			_ = b.exeFile.Close()
		}
		b.closeUpstreamTransports()
		b.wg.Wait()
		b.muxAcceptW.Wait()
	})
}

func (b *Bridge) resetMuxLocked(old *MuxSession) {
	if old != nil {
		old.Close()
	}
	// Ignore denyAll and warnings here because only the concurrency limit is needed.
	p, _, _ := b.reloader.Current()
	maxStreams := proxypolicy.DefaultMaxConcurrentStreams
	if p != nil && p.Limits.MaxConcurrentStreams > 0 {
		maxStreams = p.Limits.MaxConcurrentStreams
	}
	m := NewMuxSession(maxStreams)
	b.mux = m
	b.muxAcceptW.Add(1)
	go func(sess *MuxSession) {
		defer b.muxAcceptW.Done()
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				return
			}
			go b.handleProxyConn(st)
		}
	}(m)
}

// Mount mounts the in-memory FUSE proxy bridge filesystem at opts.MountPoint.
func (b *Bridge) Mount() error {
	if err := config.EnsurePrivateDir(b.opts.MountPoint); err != nil {
		return fmt.Errorf("prepare proxy mount dir: %w", err)
	}
	root := &proxyRootNode{b: b}
	zero := time.Duration(0)
	opts := &fs.Options{
		MountOptions: fuse.MountOptions{
			AllowOther:    false,
			DisableXAttrs: true,
			FsName:        "agbox-proxy",
			Name:          "agbox-proxy",
			Options:       []string{"nosuid", "nodev"},
			DirectMount:   os.Geteuid() == 0,
		},
		EntryTimeout:    &zero,
		AttrTimeout:     &zero,
		NegativeTimeout: &zero,
	}
	srv, err := fs.Mount(b.opts.MountPoint, root, opts)
	if err != nil {
		return fmt.Errorf("mount proxy FUSE at %s: %w", b.opts.MountPoint, err)
	}
	b.server = srv
	return nil
}

// FUSE node implementations.

type proxyRootNode struct {
	fs.Inode
	b *Bridge
}

var _ = (fs.NodeGetattrer)((*proxyRootNode)(nil))
var _ = (fs.NodeReaddirer)((*proxyRootNode)(nil))
var _ = (fs.NodeLookuper)((*proxyRootNode)(nil))

func (n *proxyRootNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = fuse.S_IFDIR | 0o555
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	out.Nlink = 4
	return 0
}

func (n *proxyRootNode) Readdir(_ context.Context) (fs.DirStream, syscall.Errno) {
	return fs.NewListDirStream([]fuse.DirEntry{
		{Name: "bin", Mode: fuse.S_IFDIR},
		{Name: "ca.crt", Mode: fuse.S_IFREG},
		{Name: "INSTRUCTIONS.md", Mode: fuse.S_IFREG},
		{Name: "mux", Mode: fuse.S_IFDIR},
	}), 0
}

func (n *proxyRootNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	switch name {
	case "bin":
		child := &proxyBinDirNode{b: n.b}
		out.Mode = fuse.S_IFDIR | 0o555
		out.Uid = n.b.opts.GuestUID
		out.Gid = n.b.opts.GuestGID
		return n.NewInode(ctx, child, fs.StableAttr{Mode: fuse.S_IFDIR, Ino: 2}), 0
	case "ca.crt":
		pemBytes := n.b.ca.CertPEM()
		child := &proxyStaticFileNode{b: n.b, data: pemBytes, mode: 0o444}
		out.Mode = fuse.S_IFREG | 0o444
		out.Size = uint64(len(pemBytes))
		out.Uid = n.b.opts.GuestUID
		out.Gid = n.b.opts.GuestGID
		return n.NewInode(ctx, child, fs.StableAttr{Mode: fuse.S_IFREG, Ino: 3}), 0
	case "mux":
		child := &proxyMuxDirNode{b: n.b}
		out.Mode = fuse.S_IFDIR | 0o700
		out.Uid = n.b.opts.GuestUID
		out.Gid = n.b.opts.GuestGID
		return n.NewInode(ctx, child, fs.StableAttr{Mode: fuse.S_IFDIR, Ino: 4}), 0
	case "INSTRUCTIONS.md":
		data := []byte(InstructionsMarkdown)
		child := &proxyStaticFileNode{b: n.b, data: data, mode: 0o444}
		out.Mode = fuse.S_IFREG | 0o444
		out.Size = uint64(len(data))
		out.Uid = n.b.opts.GuestUID
		out.Gid = n.b.opts.GuestGID
		return n.NewInode(ctx, child, fs.StableAttr{Mode: fuse.S_IFREG, Ino: 5}), 0
	default:
		return nil, syscall.ENOENT
	}
}

type proxyBinDirNode struct {
	fs.Inode
	b *Bridge
}

func (n *proxyBinDirNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = fuse.S_IFDIR | 0o555
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	out.Nlink = 2
	return 0
}

func (n *proxyBinDirNode) Readdir(_ context.Context) (fs.DirStream, syscall.Errno) {
	return fs.NewListDirStream([]fuse.DirEntry{
		{Name: GuestClientName, Mode: fuse.S_IFREG},
	}), 0
}

func (n *proxyBinDirNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	if name != GuestClientName || n.b.exeFile == nil {
		return nil, syscall.ENOENT
	}
	child := &proxyExeNode{b: n.b}
	out.Mode = fuse.S_IFREG | 0o555
	out.Size = n.b.exeSize
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	return n.NewInode(ctx, child, fs.StableAttr{Mode: fuse.S_IFREG, Ino: 10}), 0
}

type proxyExeNode struct {
	fs.Inode
	b *Bridge
}

func (n *proxyExeNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = fuse.S_IFREG | 0o555
	out.Size = n.b.exeSize
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	out.Nlink = 1
	return 0
}

func (n *proxyExeNode) Open(_ context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_APPEND|syscall.O_TRUNC) != 0 {
		return nil, 0, syscall.EACCES
	}
	return &readerAtHandle{rdr: n.b.exeFile, size: n.b.exeSize}, fuse.FOPEN_KEEP_CACHE, 0
}

type proxyStaticFileNode struct {
	fs.Inode
	b    *Bridge
	data []byte
	mode uint32
}

func (n *proxyStaticFileNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = fuse.S_IFREG | n.mode
	out.Size = uint64(len(n.data))
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	out.Nlink = 1
	return 0
}

func (n *proxyStaticFileNode) Open(_ context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_APPEND|syscall.O_TRUNC) != 0 {
		return nil, 0, syscall.EACCES
	}
	return &readerAtHandle{rdr: bytes.NewReader(n.data), size: uint64(len(n.data))}, fuse.FOPEN_KEEP_CACHE, 0
}

type readerAtHandle struct {
	rdr  io.ReaderAt
	size uint64
}

func (h *readerAtHandle) Read(_ context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	if off < 0 || uint64(off) >= h.size {
		return fuse.ReadResultData(nil), 0
	}
	n, err := h.rdr.ReadAt(dest, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, syscall.EIO
	}
	return fuse.ReadResultData(dest[:n]), 0
}

type proxyMuxDirNode struct {
	fs.Inode
	b *Bridge
}

func (n *proxyMuxDirNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = fuse.S_IFDIR | 0o700
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	out.Nlink = 2
	return 0
}

func (n *proxyMuxDirNode) Readdir(_ context.Context) (fs.DirStream, syscall.Errno) {
	return fs.NewListDirStream([]fuse.DirEntry{
		{Name: "tx", Mode: fuse.S_IFREG},
		{Name: "rx", Mode: fuse.S_IFREG},
	}), 0
}

func (n *proxyMuxDirNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	switch name {
	case "tx":
		child := &proxyMuxNode{b: n.b, isTx: true}
		out.Mode = fuse.S_IFREG | 0o200
		out.Size = muxVirtualSize
		out.Uid = n.b.opts.GuestUID
		out.Gid = n.b.opts.GuestGID
		return n.NewInode(ctx, child, fs.StableAttr{Mode: fuse.S_IFREG, Ino: 20}), 0
	case "rx":
		child := &proxyMuxNode{b: n.b, isTx: false}
		out.Mode = fuse.S_IFREG | 0o400
		out.Size = muxVirtualSize
		out.Uid = n.b.opts.GuestUID
		out.Gid = n.b.opts.GuestGID
		return n.NewInode(ctx, child, fs.StableAttr{Mode: fuse.S_IFREG, Ino: 21}), 0
	default:
		return nil, syscall.ENOENT
	}
}

type proxyMuxNode struct {
	fs.Inode
	b    *Bridge
	isTx bool
}

func (n *proxyMuxNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	if n.isTx {
		out.Mode = fuse.S_IFREG | 0o200
	} else {
		out.Mode = fuse.S_IFREG | 0o400
	}
	out.Size = muxVirtualSize
	out.Uid = n.b.opts.GuestUID
	out.Gid = n.b.opts.GuestGID
	out.Nlink = 1
	return 0
}

func (n *proxyMuxNode) Setattr(_ context.Context, _ fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	// Support msb stat-virt=off fchmod with fh == nil while rejecting uid/gid/suid/sgid changes.
	if _, ok := in.GetUID(); ok {
		return syscall.EPERM
	}
	if _, ok := in.GetGID(); ok {
		return syscall.EPERM
	}
	if mode, ok := in.GetMode(); ok {
		if mode&(syscall.S_ISUID|syscall.S_ISGID) != 0 {
			return syscall.EPERM
		}
	}
	// Ignore Getattr errno because proxyMuxNode.Getattr always populates out and returns 0.
	_ = n.Getattr(context.Background(), nil, out)
	return 0
}

func (n *proxyMuxNode) Open(_ context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	n.b.muxMu.Lock()
	defer n.b.muxMu.Unlock()
	if n.b.mux == nil || n.b.ctx.Err() != nil {
		return nil, 0, syscall.EIO
	}
	if n.isTx {
		if flags&syscall.O_ACCMODE != syscall.O_WRONLY {
			return nil, 0, syscall.EACCES
		}
		if n.b.txOpen {
			return nil, 0, syscall.EBUSY
		}
		n.b.txOpen = true
		return &proxyMuxHandle{b: n.b, sess: n.b.mux, isTx: true}, fuse.FOPEN_DIRECT_IO, 0
	}
	if flags&syscall.O_ACCMODE != syscall.O_RDONLY {
		return nil, 0, syscall.EACCES
	}
	if n.b.rxOpen {
		return nil, 0, syscall.EBUSY
	}
	n.b.rxOpen = true
	return &proxyMuxHandle{b: n.b, sess: n.b.mux, isTx: false}, fuse.FOPEN_DIRECT_IO, 0
}

type proxyMuxHandle struct {
	b    *Bridge
	sess *MuxSession
	isTx bool
}

func (h *proxyMuxHandle) Write(_ context.Context, data []byte, _ int64) (uint32, syscall.Errno) {
	if !h.isTx {
		return 0, syscall.EBADF
	}
	if err := h.sess.FeedTx(data); err != nil {
		return 0, syscall.EIO
	}
	return uint32(len(data)), 0
}

func (h *proxyMuxHandle) Read(_ context.Context, dest []byte, _ int64) (fuse.ReadResult, syscall.Errno) {
	if h.isTx {
		return nil, syscall.EBADF
	}
	n, err := h.sess.ReadRx(dest, MuxKeepaliveInterval)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return fuse.ReadResultData(nil), 0
		}
		return nil, syscall.EIO
	}
	return fuse.ReadResultData(dest[:n]), 0
}

func (h *proxyMuxHandle) Release(_ context.Context) syscall.Errno {
	h.b.muxMu.Lock()
	if h.isTx {
		h.b.txOpen = false
	} else {
		h.b.rxOpen = false
	}
	if h.b.ctx.Err() == nil && h.b.mux == h.sess {
		h.b.resetMuxLocked(h.sess)
	}
	h.b.muxMu.Unlock()
	return 0
}

// DialControl opens a verified Unix control connection to proxy.sock.
func DialControl(sockPath string) (*net.UnixConn, error) {
	wantUID := os.Geteuid()
	if err := remotebridge.VerifyUnixSocketOwner(sockPath, nil, wantUID); err != nil {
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
	if err := remotebridge.VerifyUnixSocketOwner("", conn, wantUID); err != nil {
		// Ignore close error because peer UID verification already failed.
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// QueryStatus queries the live status of one sandbox's proxy bridge over proxy.sock.
func QueryStatus(sockPath string) (*remoteproto.ProxyStatus, error) {
	return sendControlOp(sockPath, "status")
}

// LockEgress locks all proxy egress immediately and closes active streams.
func LockEgress(sockPath string) (*remoteproto.ProxyStatus, error) {
	return sendControlOp(sockPath, "lock")
}

// UnlockEgress lifts emergency proxy egress lockdown.
func UnlockEgress(sockPath string) (*remoteproto.ProxyStatus, error) {
	return sendControlOp(sockPath, "unlock")
}

// ReloadPolicy reloads the proxy policy file and revokes disallowed active streams.
func ReloadPolicy(sockPath string) (*remoteproto.ProxyStatus, error) {
	return sendControlOp(sockPath, "reload")
}

func sendControlOp(sockPath, op string) (*remoteproto.ProxyStatus, error) {
	conn, err := DialControl(sockPath)
	if err != nil {
		return nil, err
	}
	defer func() {
		// Ignore close error after control operation completes.
		_ = conn.Close()
	}()
	// Ignore deadline error because WriteFrame and ReadFrame surface any socket error.
	_ = conn.SetDeadline(time.Now().Add(proxyStatusQueryTimeout))
	if _, err := remoteproto.WriteFrame(conn, "proxy", &remoteproto.ProxyBridgeMessage{Op: op}, proxyStatusQueryMax); err != nil {
		return nil, err
	}
	typ, payload, _, err := remoteproto.ReadFrame(conn, proxyStatusQueryMax)
	if err != nil {
		return nil, err
	}
	if typ != "proxy_status" {
		return nil, fmt.Errorf("unexpected proxy status frame type %q", typ)
	}
	var st remoteproto.ProxyStatus
	if err := remoteproto.DecodeStrict(payload, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// StartDaemon spawns `agbox __filter -proxy` in the background and waits until mounted and ready.
func StartDaemon(exePath, mountDir, sockPath, policyPath, netMode string, dieWithParent bool) (*DaemonInfo, error) {
	return StartDaemonWithCreds(exePath, mountDir, sockPath, policyPath, netMode, dieWithParent, nil)
}

// StartDaemonWithCreds spawns `agbox __filter -proxy`, streaming optional credential bindings over stdin.
func StartDaemonWithCreds(exePath, mountDir, sockPath, policyPath, netMode string, dieWithParent bool, creds []CredentialBinding) (*DaemonInfo, error) {
	selfExe := exePath
	if selfExe == "" {
		var err error
		selfExe, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve agbox executable: %w", err)
		}
	}
	runDir := filepath.Dir(mountDir)
	if err := config.EnsurePrivateDir(runDir); err != nil {
		return nil, err
	}
	if err := config.EnsurePrivateDir(mountDir); err != nil {
		return nil, err
	}
	errFile := filepath.Join(runDir, "proxy.err")
	ef, err := openRegularNoFollow(errFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create proxy daemon log %s: %w", errFile, err)
	}
	// Pass -mnt immediately after -proxy so mounttab.IsFilterCmdline always locates it.
	args := []string{
		"__filter", "-proxy",
		"-mnt", mountDir,
		"-sock", sockPath,
	}
	if policyPath != "" {
		args = append(args, "-policy", policyPath)
	}
	if netMode != "" {
		args = append(args, "-net-mode", netMode)
	}
	var credStdin []byte
	if len(creds) > 0 {
		var mErr error
		credStdin, mErr = json.Marshal(creds)
		if mErr != nil {
			// Ignore close error because credential payload encoding already failed.
			_ = ef.Close()
			return nil, fmt.Errorf("encode credential swap payload: %w", mErr)
		}
		args = append(args, "-cred-stdin")
	}
	cmd := exec.Command(selfExe, args...)
	if len(credStdin) > 0 {
		cmd.Stdin = bytes.NewReader(credStdin)
	} else {
		cmd.Stdin = nil
	}
	cmd.Stdout = nil
	cmd.Stderr = ef
	sysAttr := &syscall.SysProcAttr{}
	if dieWithParent {
		sysAttr.Pdeathsig = syscall.SIGTERM
	} else {
		sysAttr.Setsid = true
	}
	cmd.SysProcAttr = sysAttr
	if err := cmd.Start(); err != nil {
		// Ignore close error because daemon startup already failed.
		_ = ef.Close()
		return nil, fmt.Errorf("start proxy bridge daemon: %w", err)
	}
	// Ignore parent close error because the child inherited the error log FD.
	_ = ef.Close()
	pid := cmd.Process.Pid
	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()

	pidFile := filepath.Join(runDir, "proxy.pid")
	cleanupFailedStart := func(alreadyExited bool) {
		if !alreadyExited {
			select {
			case exitErr := <-exitCh:
				// Ignore child exit error because failed-start cleanup already reports the startup error.
				_ = exitErr
				alreadyExited = true
			default:
			}
		}
		if !alreadyExited {
			// Ignore SIGTERM error because the child may have exited concurrently.
			_ = syscall.Kill(pid, syscall.SIGTERM)
			select {
			case exitErr := <-exitCh:
				// Ignore child exit error because failed-start cleanup already reports the startup error.
				_ = exitErr
			case <-time.After(500 * time.Millisecond):
				// Ignore SIGKILL error because the child may have exited concurrently.
				_ = syscall.Kill(pid, syscall.SIGKILL)
				select {
				case exitErr := <-exitCh:
					// Ignore child exit error because failed-start cleanup already reports the startup error.
					_ = exitErr
				case <-time.After(500 * time.Millisecond):
				}
			}
		}
		// Ignore best-effort PID file removal error during failed-start cleanup.
		_ = os.Remove(pidFile)
		if info, err := os.Lstat(sockPath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode()&os.ModeSocket != 0 {
			// Ignore best-effort socket removal error during failed-start cleanup.
			_ = os.Remove(sockPath)
		}
		if mounted, err := mounttab.IsPathMounted(mountDir); mounted || err != nil {
			ctl := mounttab.OSController{}
			if ctl.Unmount(mountDir, false) != nil {
				// Ignore lazy unmount error because cleanup already tried normal unmount.
				_ = ctl.Unmount(mountDir, true)
			}
		}
	}

	if err := writeRegularNoFollow(pidFile, []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		cleanupFailedStart(false)
		return nil, fmt.Errorf("write proxy pid file: %w", err)
	}

	var lastStatusErr error
	var lastMountErr error
	lastMounted := false
	deadline := time.Now().Add(proxyDaemonStartTimeout)
	pollInterval := 5 * time.Millisecond
	for time.Now().Before(deadline) {
		select {
		case exitErr := <-exitCh:
			cleanupFailedStart(true)
			tail := readLogTail(errFile)
			if tail != "" {
				return nil, fmt.Errorf("proxy bridge failed to start: %s", tail)
			}
			if exitErr == nil {
				return nil, errors.New("proxy bridge exited early with status 0")
			}
			return nil, fmt.Errorf("proxy bridge exited early: %v", exitErr)
		default:
		}
		_, statusErr := QueryStatus(sockPath)
		lastStatusErr = statusErr
		if statusErr == nil {
			mounted, mErr := mounttab.IsPathMounted(mountDir)
			lastMountErr = mErr
			lastMounted = mounted
			if mErr == nil && mounted {
				return &DaemonInfo{
					PID:      pid,
					MountDir: mountDir,
					SockPath: sockPath,
					ErrFile:  errFile,
				}, nil
			}
		}
		time.Sleep(pollInterval)
		if pollInterval < 25*time.Millisecond {
			pollInterval = min(pollInterval*2, 25*time.Millisecond)
		}
	}
	cleanupFailedStart(false)
	tail := readLogTail(errFile)
	if tail != "" {
		return nil, fmt.Errorf("proxy bridge failed to start: %s", tail)
	}
	if lastStatusErr != nil {
		return nil, fmt.Errorf("proxy bridge failed to start before timeout (status: %v)", lastStatusErr)
	}
	if lastMountErr != nil {
		return nil, fmt.Errorf("proxy bridge failed to start before timeout (mount check: %v)", lastMountErr)
	}
	if !lastMounted {
		return nil, errors.New("proxy bridge failed to start before timeout (mount not ready)")
	}
	return nil, errors.New("proxy bridge failed to start before timeout")
}

func openRegularNoFollow(path string, flags int, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, perm)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		// Ignore close error because stat already failed.
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		// Ignore close error because the opened path is not a regular file.
		_ = f.Close()
		return nil, fmt.Errorf("path %s is not a regular file", path)
	}
	return f, nil
}

func writeRegularNoFollow(path string, data []byte, perm os.FileMode) error {
	f, err := openRegularNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		// Ignore close error because write already failed.
		_ = f.Close()
		return err
	}
	return f.Close()
}

func readLogTail(path string) string {
	f, err := openRegularNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return ""
	}
	defer func() {
		// Ignore close error after reading the daemon log tail.
		_ = f.Close()
	}()
	if info, err := f.Stat(); err == nil && info.Size() > proxyErrLogTailMax {
		// Ignore seek error because LimitReader still bounds the read below.
		_, _ = f.Seek(info.Size()-proxyErrLogTailMax, io.SeekStart)
	}
	data, err := io.ReadAll(io.LimitReader(f, proxyErrLogTailMax))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// RunMain is the entrypoint for `agbox __filter -proxy`.
func RunMain(args []string) int {
	fsFlags := flag.NewFlagSet("__filter -proxy", flag.ContinueOnError)
	fsFlags.SetOutput(os.Stderr)
	mnt := fsFlags.String("mnt", "", "FUSE mount point")
	sock := fsFlags.String("sock", "", "Unix control socket path")
	policyPath := fsFlags.String("policy", "", "Proxy policy JSON path")
	netMode := fsFlags.String("net-mode", "", "Sandbox network mode label")
	guestUID := fsFlags.Uint("guest-uid", 1000, "Guest UID")
	guestGID := fsFlags.Uint("guest-gid", 1000, "Guest GID")
	credStdin := fsFlags.Bool("cred-stdin", false, "Read JSON credential swap bindings from stdin")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	var credBindings []CredentialBinding
	if *credStdin {
		var cErr error
		credBindings, cErr = readCredentialBindingsStdin(os.Stdin)
		if cErr != nil {
			// Ignore stderr write error because the process exits with status 1 immediately.
			_, _ = fmt.Fprintf(os.Stderr, "read credential swaps: %v\n", cErr)
			return 1
		}
	}
	if *mnt == "" || *sock == "" {
		// Ignore stderr write error because the process exits with status 2 immediately.
		_, _ = fmt.Fprintln(os.Stderr, "proxy bridge requires -mnt and -sock")
		return 2
	}
	selfExe, err := os.Executable()
	if err != nil {
		// Ignore stderr write error because the process exits with status 1 immediately.
		_, _ = fmt.Fprintf(os.Stderr, "resolve executable: %v\n", err)
		return 1
	}
	b, err := NewBridge(Options{
		MountPoint:         *mnt,
		SockPath:           *sock,
		PolicyPath:         *policyPath,
		NetMode:            *netMode,
		GuestUID:           uint32(*guestUID),
		GuestGID:           uint32(*guestGID),
		SelfExePath:        selfExe,
		CredentialBindings: credBindings,
	})
	if err != nil {
		// Ignore stderr write error because the process exits with status 1 immediately.
		_, _ = fmt.Fprintf(os.Stderr, "init proxy bridge: %v\n", err)
		return 1
	}
	if err := b.StartControlSocket(); err != nil {
		b.Close()
		// Ignore stderr write error because the process exits with status 1 immediately.
		_, _ = fmt.Fprintf(os.Stderr, "start proxy control socket: %v\n", err)
		return 1
	}
	if err := b.Mount(); err != nil {
		b.Close()
		// Ignore stderr write error because the process exits with status 1 immediately.
		_, _ = fmt.Fprintf(os.Stderr, "mount proxy FUSE: %v\n", err)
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
			b.Close()
		case <-done:
		}
	}()

	b.Wait()
	b.Close()
	return 0
}
