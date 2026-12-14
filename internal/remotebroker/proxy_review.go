package remotebroker

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"agbox/internal/proxybridge"
	"agbox/internal/proxypolicy"
	"agbox/internal/remoteproto"
)

type proxyQueueKind int

const (
	proxyKindAsk proxyQueueKind = iota
	proxyKindPrivateIP
	proxyKindRespReview
)

type proxyQueueItem struct {
	kind       proxyQueueKind
	sandbox    string
	ask        *remoteproto.ProxyAskPayload
	privIP     *remoteproto.ProxyPrivateIPConfirmPayload
	respReview *remoteproto.ProxyResponseReviewPayload
}

func (b *Broker) attachProxyBridge(ctx context.Context, sbName, proxySockPath string) {
	if b.cfg.NoProxy || proxySockPath == "" {
		return
	}
	conn, err := proxybridge.DialControl(proxySockPath)
	if err != nil {
		return
	}
	// Ignore deadline error because WriteFrame fails closed on a broken socket.
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := remoteproto.WriteFrame(conn, "proxy", &remoteproto.ProxyBridgeMessage{Op: "attach"}, 16*1024*1024); err != nil {
		// Ignore close error on failed proxy attach socket.
		_ = conn.Close()
		return
	}
	// Ignore deadline error because ReadFrame fails closed on a broken socket.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	typ, payload, _, err := remoteproto.ReadFrame(conn, 16*1024*1024)
	if err != nil || typ != "proxy" {
		// Ignore close error on failed proxy attach socket.
		_ = conn.Close()
		return
	}
	var reply remoteproto.ProxyBridgeMessage
	if err := remoteproto.DecodeStrict(payload, &reply); err != nil || reply.Op != "attach_ok" {
		// Ignore close error on rejected proxy attach socket.
		_ = conn.Close()
		return
	}
	// Ignore deadline reset errors because the read loop detects socket disconnect.
	_ = conn.SetReadDeadline(time.Time{})
	// Ignore write deadline reset error because writeProxyMsg sets a per-frame deadline.
	_ = conn.SetWriteDeadline(time.Time{})

	b.sbMu.Lock()
	old := b.proxyConn
	oldSB := b.activeProxySB
	b.proxyConn = conn
	b.activeProxySB = sbName
	if reply.Status != nil {
		b.proxyStatus = *reply.Status
	}
	b.sbMu.Unlock()
	if old != nil {
		if oldSB != "" && oldSB != sbName {
			b.clearProxyStateForSandbox(oldSB)
		}
		// Ignore close error on superseded proxy control socket.
		_ = old.Close()
	}

	netLabel := ""
	if reply.Status != nil && reply.Status.NetMode != "" {
		netLabel = ", net=" + reply.Status.NetMode
	}
	polLabel := "default(ask)"
	if reply.Status != nil && reply.Status.PolicyPath != "" {
		polLabel = filepath.Base(reply.Status.PolicyPath)
		if reply.Status.PolicyHashHex != "" {
			polLabel += " (" + reply.Status.PolicyHashHex + ")"
		}
	}
	b.queueLog(fmt.Sprintf("[agbox-review] Attached proxy for %s (policy=%s%s).", sbName, polLabel, netLabel))
	b.signalWake()

	go b.readProxyLoop(ctx, sbName, conn)
}

func (b *Broker) detachProxyBridge() {
	b.sbMu.Lock()
	conn := b.proxyConn
	sbName := b.activeProxySB
	b.proxyConn = nil
	b.activeProxySB = ""
	b.sbMu.Unlock()
	if conn != nil {
		// Ignore close error on detached proxy control socket.
		_ = conn.Close()
	}
	b.clearProxyStateForSandbox(sbName)
}

func (b *Broker) clearProxyStateForSandbox(sbName string) {
	b.queueMu.Lock()
	b.proxySessions = nil
	if sbName == "" {
		b.proxyQueue = nil
	} else if len(b.proxyQueue) > 0 {
		kept := b.proxyQueue[:0]
		for _, it := range b.proxyQueue {
			if it.sandbox == sbName {
				continue
			}
			kept = append(kept, it)
		}
		b.proxyQueue = kept
	}
	b.queueMu.Unlock()
}

func (b *Broker) writeProxyMsg(msg *remoteproto.ProxyBridgeMessage) error {
	b.sbMu.Lock()
	conn := b.proxyConn
	b.sbMu.Unlock()
	if conn == nil {
		return net.ErrClosed
	}
	b.proxyWrite.Lock()
	defer b.proxyWrite.Unlock()
	// Ignore deadline error because WriteFrame returns any socket failure.
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := remoteproto.WriteFrame(conn, "proxy", msg, 16*1024*1024)
	return err
}

func (b *Broker) sendProxyMsg(msg *remoteproto.ProxyBridgeMessage) {
	if err := b.writeProxyMsg(msg); err != nil && !errors.Is(err, net.ErrClosed) {
		b.errf("[agbox-review] WARN: failed to send proxy message %q: %v\n", msg.Op, err)
	}
}

func (b *Broker) readProxyLoop(ctx context.Context, sbName string, conn *net.UnixConn) {
	defer func() {
		b.sbMu.Lock()
		wasActive := b.proxyConn == conn
		if wasActive {
			b.proxyConn = nil
			b.activeProxySB = ""
		}
		b.sbMu.Unlock()
		if wasActive {
			b.clearProxyStateForSandbox(sbName)
		}
		// Ignore close error on closed proxy control socket.
		_ = conn.Close()
		b.queueLog(fmt.Sprintf("[agbox-review] Proxy bridge detached for %s.", sbName))
		b.signalWake()
	}()

	for ctx.Err() == nil {
		typ, payload, _, err := remoteproto.ReadFrame(conn, 16*1024*1024)
		if err != nil || typ != "proxy" {
			return
		}
		var msg remoteproto.ProxyBridgeMessage
		if err := remoteproto.DecodeStrict(payload, &msg); err != nil {
			return
		}
		switch msg.Op {
		case "ask":
			if msg.Ask != nil {
				b.enqueueProxyItem(&proxyQueueItem{kind: proxyKindAsk, sandbox: sbName, ask: msg.Ask})
			}
		case "private_ip_confirm":
			if msg.PrivateIPConfirm != nil {
				b.enqueueProxyItem(&proxyQueueItem{kind: proxyKindPrivateIP, sandbox: sbName, privIP: msg.PrivateIPConfirm})
			}
		case "resp_review":
			if msg.ResponseReview != nil {
				b.enqueueProxyItem(&proxyQueueItem{kind: proxyKindRespReview, sandbox: sbName, respReview: msg.ResponseReview})
			}
		}
	}
}

func (b *Broker) enqueueProxyItem(item *proxyQueueItem) {
	b.queueMu.Lock()
	b.proxyQueue = append(b.proxyQueue, item)
	b.queueMu.Unlock()
	b.signalWake()
}

// popPriorityProxyItem pops Phase 2 response reviews and private-IP confirmations ahead of Phase 1.
func (b *Broker) popPriorityProxyItem() (*proxyQueueItem, int) {
	b.queueMu.Lock()
	defer b.queueMu.Unlock()
	for i, it := range b.proxyQueue {
		if it.kind == proxyKindRespReview || it.kind == proxyKindPrivateIP {
			b.proxyQueue = append(b.proxyQueue[:i], b.proxyQueue[i+1:]...)
			return it, len(b.proxyQueue)
		}
	}
	return nil, 0
}

func (b *Broker) popProxyAskItem() (*proxyQueueItem, int) {
	b.queueMu.Lock()
	defer b.queueMu.Unlock()
	for i, it := range b.proxyQueue {
		if it.kind == proxyKindAsk {
			b.proxyQueue = append(b.proxyQueue[:i], b.proxyQueue[i+1:]...)
			return it, len(b.proxyQueue)
		}
	}
	return nil, 0
}

func (b *Broker) countQueuedByHost(host string, port int) (sameHost int, totalProxy int, totalCmd int) {
	b.queueMu.Lock()
	defer b.queueMu.Unlock()
	totalCmd = len(b.queue)
	for _, it := range b.proxyQueue {
		totalProxy++
		if it.kind == proxyKindAsk && it.ask != nil && it.ask.Host == host && it.ask.Port == port {
			sameHost++
		}
	}
	return sameHost, totalProxy, totalCmd
}

func (b *Broker) drainQueuedProxyAsksWithSession() {
	b.queueMu.Lock()
	var kept []*proxyQueueItem
	var resolved []struct {
		reqID  string
		allow  bool
		review bool
	}
	for _, it := range b.proxyQueue {
		if it.kind != proxyKindAsk || it.ask == nil || it.ask.ExplicitAskRule {
			kept = append(kept, it)
			continue
		}
		matched, allow := b.matchLocalProxySessionLocked(it.ask)
		if matched {
			resolved = append(resolved, struct {
				reqID  string
				allow  bool
				review bool
			}{reqID: it.ask.ReqID, allow: allow, review: b.responseReview || it.ask.ReviewRequired})
		} else {
			kept = append(kept, it)
		}
	}
	b.proxyQueue = kept
	b.queueMu.Unlock()

	for _, r := range resolved {
		b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
			Op: "decision",
			Decision: &remoteproto.ProxyDecisionPayload{
				ReqID:          r.reqID,
				Allow:          r.allow,
				ReviewResponse: r.allow && r.review,
			},
		})
	}
}

func (b *Broker) matchLocalProxySession(ask *remoteproto.ProxyAskPayload) (matched bool, allow bool) {
	b.queueMu.Lock()
	defer b.queueMu.Unlock()
	return b.matchLocalProxySessionLocked(ask)
}

func (b *Broker) matchLocalProxySessionLocked(ask *remoteproto.ProxyAskPayload) (matched bool, allow bool) {
	if ask.ExplicitAskRule {
		return false, false
	}
	// Session deny takes precedence over session allow.
	for _, sr := range b.proxySessions {
		if sr.Action != proxypolicy.ActionDeny {
			continue
		}
		if proxySessionMatchesAsk(sr, ask) {
			return true, false
		}
	}
	for _, sr := range b.proxySessions {
		if sr.Action != proxypolicy.ActionAllow {
			continue
		}
		if proxySessionMatchesAsk(sr, ask) {
			return true, true
		}
	}
	return false, false
}

func proxySessionMatchesAsk(sr proxypolicy.SessionRule, ask *remoteproto.ProxyAskPayload) bool {
	if sr.Scheme != "" && sr.Scheme != ask.Scheme {
		return false
	}
	if sr.Host != ask.Host {
		return false
	}
	expPort := sr.Port
	if expPort == 0 {
		expPort = proxypolicy.DefaultPortForScheme(ask.Scheme)
	}
	if ask.Port != expPort {
		return false
	}
	if sr.Method != "" && sr.Method != ask.Method {
		return false
	}
	if sr.PathPrefix != "" && !proxypolicy.SegmentPrefixMatches(ask.Path, sr.PathPrefix) {
		return false
	}
	return true
}

func (b *Broker) processProxyItem(ctx context.Context, item *proxyQueueItem) {
	switch item.kind {
	case proxyKindAsk:
		b.processProxyAsk(ctx, item)
	case proxyKindPrivateIP:
		b.processProxyPrivateIP(ctx, item)
	case proxyKindRespReview:
		b.processProxyRespReview(ctx, item)
	}
}

func (b *Broker) processProxyAsk(ctx context.Context, item *proxyQueueItem) {
	ask := item.ask
	if matched, allow := b.matchLocalProxySession(ask); matched {
		b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
			Op: "decision",
			Decision: &remoteproto.ProxyDecisionPayload{
				ReqID:          ask.ReqID,
				Allow:          allow,
				ReviewResponse: allow && (b.responseReview || ask.ReviewRequired),
			},
		})
		return
	}

	b.flushStdinTTY()
	remaining := b.askTimeoutDuration(nil)
	reviewResp := b.responseReview || ask.ReviewRequired
	canSession := !ask.ExplicitAskRule
	canSavePolicy := canSession && !b.cfg.NoPolicy

	urlStr := formatProxyURL(ask.Scheme, ask.Host, ask.Port, ask.Path, ask.RawQuery)
	sameHost, totalProxy, totalCmd := b.countQueuedByHost(ask.Host, ask.Port)

	c := b.palette
	for {
		b.outln()
		b.outf("%s\n", c.BoldMagenta(fmt.Sprintf("---- [PROXY %s %s] ----", strings.ToUpper(remoteproto.SanitizeLine(ask.Scheme)), remoteproto.SanitizeLine(ask.ReqID))))
		b.outf("  %s %s\n", c.Dim("Sandbox:"), c.Bold(remoteproto.SanitizeLine(item.sandbox)))
		b.outf("  %s %s %s\n", c.Dim("Request:"), c.HTTPMethod(remoteproto.SanitizeLine(ask.Method)), c.Bold(remoteproto.SanitizeLine(urlStr)))
		if ask.MatchedReason != "" {
			b.outf("  %s %s\n", c.Dim("Policy: "), c.Yellow(remoteproto.SanitizeLine(ask.MatchedReason)))
		}
		if ask.ExplicitAskRule {
			b.outf("  %s %s\n", c.Dim("Note:   "), c.Yellow("Matched explicit policy ask rule. Session and save shortcuts are disabled."))
		}
		if totalProxy > 0 || totalCmd > 0 {
			extra := ""
			if sameHost > 0 {
				extra = fmt.Sprintf(" (%d more for %s:%d)", sameHost, remoteproto.SanitizeLine(ask.Host), ask.Port)
			}
			b.outf("  %s %d cmd, %d proxy%s\n", c.Dim("Queued: "), totalCmd, totalProxy, extra)
		}
		if ask.BodySize > 0 {
			b.outf("  %s %d byte(s)\n", c.Dim("Body:   "), ask.BodySize)
			if preview, err := base64.StdEncoding.DecodeString(ask.BodyPreviewB64); err == nil && len(preview) > 0 && !remoteproto.IsBinary(preview) {
				b.outln(remoteproto.SanitizeMultiline(string(preview), "    | ", 6, 512))
			}
		}

		var actions []string
		actions = append(actions, c.BoldGreen("[a]llow-once"))
		if !reviewResp {
			actions = append(actions, c.Cyan("[o]allow+review-resp"))
		}
		if canSession {
			actions = append(actions, c.Cyan("[s]ession-path"), c.Cyan("[sd]session-domain"), c.Red("[dd]deny-domain"))
		}
		if canSavePolicy {
			actions = append(actions, c.Yellow("[sp]save-policy"))
		}
		actions = append(actions, c.Cyan("[v]iew"), c.BoldRed("[d]eny (default)"))
		b.outf("%s (%s): ", c.Bold("Choice"), strings.Join(actions, "  "))

		start := time.Now()
		pCtx, pCancel := context.WithTimeout(ctx, remaining)
		line, err := b.readLinePoll(pCtx)
		pCancel()
		remaining -= time.Since(start)
		if err != nil {
			b.outln("\n[agbox-review] Proxy approval timed out. Denying.")
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:       "decision",
				Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: false},
			})
			return
		}

		choice := strings.ToLower(strings.TrimSpace(line))
		switch choice {
		case "", "d", "deny":
			b.outf("%s %s %s %s\n", c.Dim("[agbox-review]"), c.BoldRed("DENIED"), remoteproto.SanitizeLine(ask.Method), remoteproto.SanitizeLine(urlStr))
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:       "decision",
				Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: false},
			})
			return

		case "a", "allow":
			b.outf("%s %s %s %s\n", c.Dim("[agbox-review]"), c.BoldGreen("ALLOWED"), remoteproto.SanitizeLine(ask.Method), remoteproto.SanitizeLine(urlStr))
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:       "decision",
				Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: true, ReviewResponse: reviewResp},
			})
			return

		case "o":
			b.outf("%s %s (with response review) %s %s\n", c.Dim("[agbox-review]"), c.BoldGreen("ALLOWED"), remoteproto.SanitizeLine(ask.Method), remoteproto.SanitizeLine(urlStr))
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:       "decision",
				Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: true, ReviewResponse: true},
			})
			return

		case "s":
			if !canSession {
				continue
			}
			sr := proxypolicy.SessionRule{
				Action:     proxypolicy.ActionAllow,
				Scheme:     ask.Scheme,
				Host:       ask.Host,
				Port:       ask.Port,
				Method:     ask.Method,
				PathPrefix: ask.Path,
			}
			b.addProxySessionRule(sr)
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:       "decision",
				Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: true, ReviewResponse: reviewResp},
			})
			b.drainQueuedProxyAsksWithSession()
			return

		case "sd":
			if !canSession {
				continue
			}
			b.outf("Allow entire host %s:%d for this session? [y/N]: ", remoteproto.SanitizeLine(ask.Host), ask.Port)
			subTimeout := min(remaining, 30*time.Second)
			if subTimeout <= 0 {
				b.outln("\n[agbox-review] Proxy approval timed out. Denying.")
				b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
					Op:       "decision",
					Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: false},
				})
				return
			}
			subStart := time.Now()
			subCtx, subCancel := context.WithTimeout(ctx, subTimeout)
			cLine, cErr := b.readLinePoll(subCtx)
			subCancel()
			remaining -= time.Since(subStart)
			if cErr != nil {
				if remaining <= 0 || ctx.Err() != nil {
					b.outln("\n[agbox-review] Proxy approval timed out. Denying.")
					b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
						Op:       "decision",
						Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: false},
					})
					return
				}
				b.outln("\n[agbox-review] Confirmation timed out.")
				continue
			}
			if strings.ToLower(strings.TrimSpace(cLine)) != "y" {
				continue
			}
			sr := proxypolicy.SessionRule{
				Action: proxypolicy.ActionAllow,
				Scheme: ask.Scheme,
				Host:   ask.Host,
				Port:   ask.Port,
			}
			b.addProxySessionRule(sr)
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:       "decision",
				Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: true, ReviewResponse: reviewResp},
			})
			b.drainQueuedProxyAsksWithSession()
			return

		case "dd":
			if !canSession {
				continue
			}
			sr := proxypolicy.SessionRule{
				Action: proxypolicy.ActionDeny,
				Scheme: ask.Scheme,
				Host:   ask.Host,
				Port:   ask.Port,
			}
			b.addProxySessionRule(sr)
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:       "decision",
				Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: false},
			})
			b.drainQueuedProxyAsksWithSession()
			return

		case "sp":
			if !canSavePolicy {
				continue
			}
			subTimeout := min(remaining, 30*time.Second)
			if subTimeout <= 0 {
				b.outln("\n[agbox-review] Proxy approval timed out. Denying.")
				b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
					Op:       "decision",
					Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: false},
				})
				return
			}
			subStart := time.Now()
			subCtx, subCancel := context.WithTimeout(ctx, subTimeout)
			saved := b.handleSaveProxyPolicyRule(subCtx, ask)
			subCancel()
			remaining -= time.Since(subStart)
			if saved {
				b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
					Op:       "decision",
					Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: true, ReviewResponse: reviewResp},
				})
				b.drainQueuedProxyAsksWithSession()
				return
			}
			if remaining <= 0 || ctx.Err() != nil {
				b.outln("\n[agbox-review] Proxy approval timed out. Denying.")
				b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
					Op:       "decision",
					Decision: &remoteproto.ProxyDecisionPayload{ReqID: ask.ReqID, Allow: false},
				})
				return
			}

		case "v":
			b.viewText(ctx, formatProxyAskDetail(ask))
		}
	}
}

func (b *Broker) addProxySessionRule(sr proxypolicy.SessionRule) {
	b.queueMu.Lock()
	b.proxySessions = append(b.proxySessions, sr)
	b.queueMu.Unlock()
	b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
		Op: "session_rule",
		SessionRule: &remoteproto.ProxySessionRulePayload{
			Action:     string(sr.Action),
			Scheme:     sr.Scheme,
			Host:       sr.Host,
			Port:       sr.Port,
			Method:     sr.Method,
			PathPrefix: sr.PathPrefix,
			AllowIP:    sr.AllowIP,
		},
	})
}

func (b *Broker) handleSaveProxyPolicyRule(ctx context.Context, ask *remoteproto.ProxyAskPayload) bool {
	targetPath := ask.PolicyPath
	createIfMissing := false
	if targetPath == "" {
		if b.cfg.DataDir == "" {
			b.outln("[agbox-review] Cannot determine proxy policy file path.")
			return false
		}
		targetPath = filepath.Join(b.cfg.DataDir, "proxy-policy.json")
		createIfMissing = true
	}
	b.outf("Save literal allow rule to %s:\n", remoteproto.SanitizeLine(targetPath))
	b.outf("  [1] %s %s (path prefix)\n", remoteproto.SanitizeLine(ask.Method), remoteproto.SanitizeLine(formatProxyURL(ask.Scheme, ask.Host, ask.Port, ask.Path, "")))
	b.outf("  [2] %s %s:%d (any path)\n", remoteproto.SanitizeLine(ask.Method), remoteproto.SanitizeLine(ask.Host), ask.Port)
	b.outf("  [3] Any method on %s:%d (any path)\n", remoteproto.SanitizeLine(ask.Host), ask.Port)
	b.out("Select scope [1/2/3] or Enter to cancel: ")
	line, err := b.readLinePoll(ctx)
	if err != nil {
		return false
	}
	scope := strings.TrimSpace(line)
	if scope != "1" && scope != "2" && scope != "3" {
		return false
	}
	b.out("Confirm writing rule to policy file? [y/N]: ")
	conf, err := b.readLinePoll(ctx)
	if err != nil || strings.ToLower(strings.TrimSpace(conf)) != "y" {
		return false
	}

	rule := proxypolicy.Rule{
		ID:          "saved-" + sanitizeRuleToken(ask.Host),
		Description: "Saved interactively from agbox review",
		Action:      proxypolicy.ActionAllow,
		Schemes:     []string{ask.Scheme},
		Hosts:       []string{ask.Host},
		Ports:       []int{ask.Port},
	}
	switch scope {
	case "1":
		rule.Methods = []string{ask.Method}
		rule.Paths = proxypolicy.PathMatcher{Prefix: []string{ask.Path}}
	case "2":
		rule.Methods = []string{ask.Method}
		rule.Paths = proxypolicy.PathMatcher{AllowAnyPath: true}
	case "3":
		rule.Paths = proxypolicy.PathMatcher{AllowAnyPath: true}
	}
	if _, err := proxypolicy.AppendLiteralRule(targetPath, ask.PolicyHashHex, rule, createIfMissing); err != nil {
		b.errf("[agbox-review] Save policy rule failed: %v\n", err)
		return false
	}
	sr := proxypolicy.SessionRule{
		Action: proxypolicy.ActionAllow,
		Scheme: ask.Scheme,
		Host:   ask.Host,
		Port:   ask.Port,
	}
	switch scope {
	case "1":
		sr.Method = ask.Method
		sr.PathPrefix = ask.Path
	case "2":
		sr.Method = ask.Method
	}
	b.addProxySessionRule(sr)
	b.outf("[agbox-review] Saved rule to %s.\n", remoteproto.SanitizeLine(targetPath))
	return true
}

func sanitizeRuleToken(host string) string {
	var b strings.Builder
	for i := 0; i < len(host) && b.Len() < 32; i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else if c == '.' || c == ':' {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "host"
	}
	return b.String()
}

func (b *Broker) processProxyPrivateIP(ctx context.Context, item *proxyQueueItem) {
	p := item.privIP
	c := b.palette
	b.flushStdinTTY()
	b.outln()
	b.outf("%s\n", c.BoldRed(fmt.Sprintf("---- [PROXY %s IP CONFIRM] ----", strings.ToUpper(remoteproto.SanitizeLine(p.IPClass)))))
	b.outf("  %s     %s\n", c.Dim("Sandbox:"), c.Bold(remoteproto.SanitizeLine(item.sandbox)))
	b.outf("  %s      %s %s\n", c.Dim("Target:"), c.HTTPMethod(remoteproto.SanitizeLine(p.Method)), c.Bold(remoteproto.SanitizeLine(formatProxyURL(p.Scheme, p.Host, p.Port, p.Path, ""))))
	b.outf("  %s %s (%s)\n", c.Dim("Resolved IP:"), c.BoldYellow(remoteproto.SanitizeLine(p.ResolvedIP)), remoteproto.SanitizeLine(p.IPClass))
	b.outf("Allow dialing this private/loopback IP? (%s  %s  %s): ", c.BoldGreen("[a]llow-once"), c.Cyan("[s]ession-ip"), c.BoldRed("[d]eny default"))

	pCtx, cancel := context.WithTimeout(ctx, b.askTimeoutDuration(nil))
	line, err := b.readLinePoll(pCtx)
	cancel()
	if err != nil {
		b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
			Op:       "private_ip_decision",
			Decision: &remoteproto.ProxyDecisionPayload{ReqID: p.ReqID, Allow: false},
		})
		return
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "a", "allow":
		b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
			Op:       "private_ip_decision",
			Decision: &remoteproto.ProxyDecisionPayload{ReqID: p.ReqID, Allow: true},
		})
	case "s":
		b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
			Op:       "private_ip_decision",
			Decision: &remoteproto.ProxyDecisionPayload{ReqID: p.ReqID, Allow: true, Reason: "session"},
		})
	default:
		b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
			Op:       "private_ip_decision",
			Decision: &remoteproto.ProxyDecisionPayload{ReqID: p.ReqID, Allow: false},
		})
	}
}

func (b *Broker) processProxyRespReview(ctx context.Context, item *proxyQueueItem) {
	rv := item.respReview
	b.flushStdinTTY()

	curBody, decErr := base64.StdEncoding.DecodeString(rv.BodyB64)
	if decErr != nil {
		b.errf("[agbox-review] ERROR: failed to decode response body preview: %v. Denying.\n", decErr)
		b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
			Op:               "resp_decision",
			ResponseDecision: &remoteproto.ProxyResponseDecisionPayload{ReqID: rv.ReqID, Approve: false},
		})
		return
	}
	bodyEdited := false
	remaining := b.askTimeoutDuration(nil)

	c := b.palette
	for {
		b.outln()
		b.outf("%s\n", c.BoldBlue(fmt.Sprintf("---- [PROXY RESPONSE %s] ----", remoteproto.SanitizeLine(rv.ReqID))))
		b.outf("  %s %s\n", c.Dim("Sandbox:"), c.Bold(remoteproto.SanitizeLine(item.sandbox)))
		b.outf("  %s %s %s\n", c.Dim("Request:"), c.HTTPMethod(remoteproto.SanitizeLine(rv.Method)), c.Bold(remoteproto.SanitizeLine(formatProxyURL(rv.Scheme, rv.Host, rv.Port, rv.Path, ""))))
		b.outf("  %s  %s (%dms)\n", c.Dim("Status:"), c.HTTPStatus(remoteproto.SanitizeLine(rv.Status)), rv.DurationMS)
		if rv.ContentType != "" {
			b.outf("  %s    %s\n", c.Dim("Type:"), remoteproto.SanitizeLine(rv.ContentType))
		}
		if rv.RedirectTarget != "" {
			b.outf("  %s %s (not auto-followed)\n", c.Dim("Redirect:"), c.Cyan(remoteproto.SanitizeLine(rv.RedirectTarget)))
		}
		if rv.RedactedCount > 0 {
			b.outf("  %s %s\n", c.Dim("Redacted:"), c.Yellow(fmt.Sprintf("%d pattern(s) auto-masked", rv.RedactedCount)))
		}
		if rv.IsSSE {
			b.outf("  %s    %s\n", c.Dim("Note:"), c.Yellow("Streaming SSE response cannot be buffered for Phase 2 inspection."))
			b.outf("%s (%s  %s): ", c.Bold("Choice"), c.BoldGreen("[a]pprove-stream-unbuffered"), c.BoldRed("[d]eny default"))
		} else {
			b.outf("  %s    %d byte(s)\n", c.Dim("Body:"), len(curBody))
			if len(curBody) > 0 && !remoteproto.IsBinary(curBody) {
				b.outln(remoteproto.SanitizeMultiline(string(curBody), "    | ", 12, 2048))
			} else if len(curBody) > 0 {
				b.outln(c.Dim("    | <binary body>"))
			}
			var actions []string
			actions = append(actions, c.BoldGreen("[a]pprove"), c.Cyan("[v]iew-full"))
			if !remoteproto.IsBinary(curBody) {
				actions = append(actions, c.Yellow("[r]edact-edit"))
			}
			actions = append(actions, c.BoldRed("[d]eny (default)"))
			b.outf("%s (%s): ", c.Bold("Choice"), strings.Join(actions, "  "))
		}

		start := time.Now()
		pCtx, cancel := context.WithTimeout(ctx, remaining)
		line, err := b.readLinePoll(pCtx)
		cancel()
		remaining -= time.Since(start)
		if err != nil {
			b.outln("\n[agbox-review] Response review timed out. Denying.")
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:               "resp_decision",
				ResponseDecision: &remoteproto.ProxyResponseDecisionPayload{ReqID: rv.ReqID, Approve: false},
			})
			return
		}

		choice := strings.ToLower(strings.TrimSpace(line))
		switch choice {
		case "", "d", "deny":
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:               "resp_decision",
				ResponseDecision: &remoteproto.ProxyResponseDecisionPayload{ReqID: rv.ReqID, Approve: false},
			})
			return

		case "a", "approve":
			dec := &remoteproto.ProxyResponseDecisionPayload{
				ReqID:             rv.ReqID,
				Approve:           true,
				StreamWithoutBuff: rv.IsSSE,
				BodyEdited:        bodyEdited,
			}
			if bodyEdited {
				dec.EditedBodyB64 = base64.StdEncoding.EncodeToString(curBody)
			}
			b.sendProxyMsg(&remoteproto.ProxyBridgeMessage{
				Op:               "resp_decision",
				ResponseDecision: dec,
			})
			return

		case "v":
			if !rv.IsSSE {
				b.viewText(ctx, formatProxyRespDetail(rv, curBody))
			}

		case "r":
			if !rv.IsSSE && !remoteproto.IsBinary(curBody) {
				edited, eErr := b.editBytes(ctx, "proxy-resp", curBody)
				if eErr != nil {
					if !errors.Is(eErr, context.Canceled) {
						b.errf("[agbox-review] Editor failed: %v\n", eErr)
					}
					continue
				}
				curBody = edited
				bodyEdited = true
			}
		}
	}
}

func formatProxyURL(scheme, host string, port int, path, rawQuery string) string {
	isDefault := (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
	authority := host
	if !isDefault {
		authority = fmt.Sprintf("%s:%d", host, port)
	}
	u := fmt.Sprintf("%s://%s%s", scheme, authority, path)
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	return u
}

func formatProxyAskDetail(ask *remoteproto.ProxyAskPayload) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s\n\nHeaders:\n", remoteproto.SanitizeLine(ask.Method), remoteproto.SanitizeLine(formatProxyURL(ask.Scheme, ask.Host, ask.Port, ask.Path, ask.RawQuery)))
	for k, vals := range ask.Headers {
		for _, v := range vals {
			low := strings.ToLower(k)
			if low == "authorization" || low == "cookie" {
				v = "[MASKED]"
			}
			fmt.Fprintf(&sb, "  %s: %s\n", remoteproto.SanitizeLine(k), remoteproto.SanitizeLine(v))
		}
	}
	if ask.BodySize > 0 {
		body, err := base64.StdEncoding.DecodeString(ask.BodyPreviewB64)
		fmt.Fprintf(&sb, "\nBody (%d bytes):\n", ask.BodySize)
		if err != nil {
			sb.WriteString("  <invalid base64 body preview>\n")
		} else if remoteproto.IsBinary(body) {
			sb.WriteString("  <binary body>\n")
		} else {
			sb.WriteString(remoteproto.SanitizeMultiline(string(body), "  ", 0, 0))
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

func formatProxyRespDetail(rv *remoteproto.ProxyResponseReviewPayload, body []byte) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "HTTP %s (%s %s)\n\nHeaders:\n", remoteproto.SanitizeLine(rv.Status), remoteproto.SanitizeLine(rv.Method), remoteproto.SanitizeLine(formatProxyURL(rv.Scheme, rv.Host, rv.Port, rv.Path, "")))
	for k, vals := range rv.Headers {
		for _, v := range vals {
			fmt.Fprintf(&sb, "  %s: %s\n", remoteproto.SanitizeLine(k), remoteproto.SanitizeLine(v))
		}
	}
	fmt.Fprintf(&sb, "\nBody (%d bytes):\n", len(body))
	if remoteproto.IsBinary(body) {
		sb.WriteString("  <binary body>\n")
	} else {
		sb.WriteString(remoteproto.SanitizeMultiline(string(body), "  ", 0, 0))
		sb.WriteByte('\n')
	}
	return sb.String()
}
