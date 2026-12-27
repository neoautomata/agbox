package proxybridge

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"agbox/internal/proxypolicy"
	"agbox/internal/remoteproto"
)

const (
	proxyMaxHeaderBytes    = 64 * 1024
	proxyReadHeaderTimeout = 15 * time.Second
	proxyMaxAskPreview     = 4 * 1024
	proxyMaxPendingAsks    = 16
	proxyDenyBody          = "agbox-proxy: request denied\n"
	proxyRespDenyBody      = "agbox-proxy: response denied\n"
)

var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"proxy-connection":    true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

// handleProxyConn processes one guest TCP connection arriving over the FUSE mux.
func (b *Bridge) handleProxyConn(conn net.Conn) {
	defer func() {
		// Ignore close error on connection teardown.
		_ = conn.Close()
	}()
	br := bufio.NewReaderSize(conn, 8*1024)
	// Ignore deadline error because the subsequent read returns any connection failure.
	_ = conn.SetReadDeadline(time.Now().Add(proxyReadHeaderTimeout))

	req, err := readBoundedHTTPRequest(br, proxyMaxHeaderBytes)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			writeSimpleHTTPResponse(conn, http.StatusBadRequest, "agbox-proxy: malformed request\n")
		}
		return
	}
	// Ignore deadline reset error because later I/O surfaces any closed connection.
	_ = conn.SetReadDeadline(time.Time{})

	if req.Method == http.MethodConnect {
		b.handleConnect(conn, req)
		return
	}
	b.handlePlainHTTP(conn, br, req)
}

func readBoundedHTTPRequest(br *bufio.Reader, maxHeaderBytes int) (*http.Request, error) {
	// Peek/read header block up to maxHeaderBytes to prevent header memory exhaustion.
	hdrBuf := bytes.NewBuffer(nil)
	for {
		rem := maxHeaderBytes + 1 - hdrBuf.Len()
		line, err := readLineBounded(br, rem)
		if err != nil {
			if errors.Is(err, io.EOF) && hdrBuf.Len() == 0 && len(line) == 0 {
				return nil, io.EOF
			}
			return nil, err
		}
		hdrBuf.Write(line)
		if hdrBuf.Len() > maxHeaderBytes {
			return nil, errors.New("request headers exceed limit")
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			break
		}
	}
	// Reject duplicate Host or Content-Length headers and CL+TE before http.ReadRequest merges them.
	if err := validateRawHeaders(hdrBuf.Bytes()); err != nil {
		return nil, err
	}
	// Parse only the header block, then attach br directly so no temporary bufio.Reader over-reads br.
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(hdrBuf.Bytes())))
	if err != nil {
		return nil, err
	}
	switch {
	case len(req.TransferEncoding) > 0 && req.TransferEncoding[0] == "chunked":
		req.Body = io.NopCloser(&chunkedBodyReader{
			cr: httputil.NewChunkedReader(br),
			br: br,
		})
	case req.ContentLength > 0:
		req.Body = io.NopCloser(io.LimitReader(br, req.ContentLength))
	default:
		req.Body = http.NoBody
	}
	return req, nil
}

type chunkedBodyReader struct {
	cr           io.Reader
	br           *bufio.Reader
	trailersDone bool
}

func (c *chunkedBodyReader) Read(p []byte) (int, error) {
	n, err := c.cr.Read(p)
	if errors.Is(err, io.EOF) && !c.trailersDone {
		c.trailersDone = true
		// Drain optional chunk trailers up to the terminating empty line.
		rem := proxyMaxHeaderBytes + 1
		for {
			line, lErr := readLineBounded(c.br, rem)
			if lErr != nil {
				return n, lErr
			}
			rem -= len(line)
			if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
				break
			}
			if rem <= 0 {
				return n, errors.New("chunked trailers exceed limit")
			}
		}
	}
	return n, err
}

func readLineBounded(br *bufio.Reader, limit int) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("header line exceeds limit")
	}
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(frag) > 0 {
			if len(out)+len(frag) > limit {
				return nil, errors.New("header line exceeds limit")
			}
			out = append(out, frag...)
		}
		if err == nil {
			return out, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return out, err
	}
}

func validateRawHeaders(raw []byte) error {
	lines := strings.Split(string(raw), "\n")
	if len(lines) < 2 {
		return errors.New("incomplete HTTP request")
	}
	hostCount := 0
	clCount := 0
	hasTE := false
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return errors.New("malformed HTTP header line")
		}
		name := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])
		switch name {
		case "host":
			hostCount++
			if hostCount > 1 {
				return errors.New("duplicate Host header")
			}
		case "content-length":
			clCount++
			if clCount > 1 {
				return errors.New("duplicate Content-Length header")
			}
		case "transfer-encoding":
			hasTE = true
			if !strings.EqualFold(val, "chunked") {
				return fmt.Errorf("unsupported Transfer-Encoding %q", val)
			}
		case "expect":
			return errors.New("expect header is not permitted")
		}
	}
	if clCount > 0 && hasTE {
		return errors.New("conflicting Content-Length and Transfer-Encoding headers")
	}
	return nil
}

func parseHostPortStrict(hostPort string, defaultPort int) (string, int, error) {
	rawHost := hostPort
	port := defaultPort
	if strings.HasPrefix(hostPort, "[") {
		if idx := strings.LastIndex(hostPort, "]:"); idx > 0 {
			rawHost = hostPort[:idx+1]
			p, err := strconv.Atoi(hostPort[idx+2:])
			if err != nil || p < 1 || p > 65535 {
				return "", 0, fmt.Errorf("invalid port in %q", hostPort)
			}
			port = p
		}
	} else if h, pStr, err := net.SplitHostPort(hostPort); err == nil {
		rawHost = h
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", hostPort)
		}
		port = p
	}
	canon, _, err := proxypolicy.CanonicalizeHost(rawHost)
	if err != nil {
		return "", 0, err
	}
	return canon, port, nil
}

// mitmServerTLSConfig builds a per-CONNECT TLS config that enforces SNI
// pinning and shares the sandbox ephemeral session ticket key for resumption.
func (b *Bridge) mitmServerTLSConfig(canonHost string, leafCert *tls.Certificate) *tls.Config {
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "" {
				sniHost, _, sniErr := proxypolicy.CanonicalizeHost(hello.ServerName)
				if sniErr != nil || sniHost != canonHost {
					return nil, errors.New("TLS SNI does not match CONNECT host")
				}
			}
			return nil, nil
		},
	}
	if b != nil && b.ca != nil {
		tlsCfg.SetSessionTicketKeys([][32]byte{b.ca.SessionTicketKey()})
	}
	return tlsCfg
}

func (b *Bridge) handleConnect(conn net.Conn, req *http.Request) {
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	canonHost, port, err := parseHostPortStrict(target, 443)
	if err != nil {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		return
	}

	// Pre-DNS, pre-MITM host/port policy check.
	p, denyAll, sessRules := b.snapshotPolicyAndSession()
	if denyAll {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		return
	}
	dec := proxypolicy.EvaluateConnect(p, canonHost, port, sessRules)
	if dec.Action == proxypolicy.ActionDeny {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		return
	}

	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	if dec.Action == proxypolicy.ActionAllow && dec.TLSMode == proxypolicy.TLSModePassthrough && !b.credSwap.HasHost(canonHost) {
		streamID := b.registerActiveStream("https", canonHost, port, func() {
			// Ignore close error during stream revocation or lockdown teardown.
			_ = conn.Close()
		})
		if streamID == 0 {
			return
		}
		defer b.unregisterActiveStream(streamID)
		b.handlePassthroughTunnel(conn, canonHost, port, dec, p)
		return
	}

	// MITM mode: mint leaf cert and enforce ClientHello SNI == canonical CONNECT host.
	leafCert, err := b.ca.LeafCertForHost(canonHost)
	if err != nil {
		return
	}
	tlsCfg := b.mitmServerTLSConfig(canonHost, leafCert)
	tlsConn := tls.Server(conn, tlsCfg)
	// Ignore deadline error because Handshake surfaces any connection failure.
	_ = tlsConn.SetDeadline(time.Now().Add(proxyReadHeaderTimeout))
	if err := tlsConn.Handshake(); err != nil {
		// Ignore close error after a failed TLS handshake.
		_ = tlsConn.Close()
		return
	}
	// Ignore deadline reset error because later reads surface any closed connection.
	_ = tlsConn.SetDeadline(time.Time{})

	streamID := b.registerActiveStream("https", canonHost, port, func() {
		// Ignore close error during stream revocation or lockdown teardown.
		_ = tlsConn.Close()
	})
	if streamID == 0 {
		return
	}
	defer b.unregisterActiveStream(streamID)

	// Serve sequential HTTP/1.1 requests inside the MITM tunnel (no pipelining).
	tlsBR := bufio.NewReaderSize(tlsConn, 8*1024)
	for {
		// Ignore deadline error because the subsequent read surfaces any connection failure.
		_ = tlsConn.SetReadDeadline(time.Now().Add(proxyReadHeaderTimeout))
		innerReq, err := readBoundedHTTPRequest(tlsBR, proxyMaxHeaderBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				writeSimpleHTTPResponse(tlsConn, http.StatusBadRequest, "agbox-proxy: malformed request\n")
			}
			return
		}
		// Ignore deadline reset error because later I/O surfaces any closed connection.
		_ = tlsConn.SetReadDeadline(time.Time{})

		if innerReq.Method == http.MethodConnect {
			writeSimpleHTTPResponse(tlsConn, http.StatusForbidden, proxyDenyBody)
			return
		}
		// Require origin-form request target inside CONNECT tunnel.
		if innerReq.URL.Scheme != "" || innerReq.URL.Host != "" || !strings.HasPrefix(innerReq.RequestURI, "/") || strings.Contains(innerReq.RequestURI, "#") {
			writeSimpleHTTPResponse(tlsConn, http.StatusForbidden, proxyDenyBody)
			return
		}
		// Check that the inner Host header matches the CONNECT target.
		innerHost, innerPort, hErr := parseHostPortStrict(innerReq.Host, port)
		if hErr != nil || innerHost != canonHost || innerPort != port {
			writeSimpleHTTPResponse(tlsConn, http.StatusMisdirectedRequest, proxyDenyBody)
			return
		}
		keepAlive := b.processHTTPRequest(tlsConn, "https", canonHost, port, innerReq)
		if !keepAlive {
			return
		}
	}
}

func (b *Bridge) handlePassthroughTunnel(conn net.Conn, canonHost string, port int, dec proxypolicy.Decision, p *proxypolicy.Policy) {
	// Peek the initial TLS ClientHello record and check that SNI matches canonHost.
	// Ignore deadline error because the peek read surfaces any connection failure.
	_ = conn.SetReadDeadline(time.Now().Add(proxyReadHeaderTimeout))
	peeked, sni, err := peekTLSClientHelloSNI(conn)
	// Ignore deadline reset error because later I/O surfaces any closed connection.
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	if sni != "" {
		sniCanon, _, sniErr := proxypolicy.CanonicalizeHost(sni)
		if sniErr != nil || sniCanon != canonHost {
			return
		}
	} else if _, ipErr := netip.ParseAddr(canonHost); ipErr != nil {
		// Require SNI for hostname passthrough to prevent domain fronting on shared CDNs.
		return
	}

	ctx, cancel := context.WithTimeout(b.baseCtx(), time.Duration(p.Limits.RequestTimeoutSec)*time.Second)
	defer cancel()
	dialIP, err := b.resolveAndCheckDialIP(ctx, p, "https", "CONNECT", canonHost, port, "/", dec)
	if err != nil {
		return
	}
	dialAddr := net.JoinHostPort(dialIP.String(), strconv.Itoa(port))
	upConn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return
	}
	defer func() {
		// Ignore close error on upstream tunnel teardown.
		_ = upConn.Close()
	}()
	if _, err := upConn.Write(peeked); err != nil {
		return
	}
	stopCancel := context.AfterFunc(ctx, func() {
		// Ignore close error because context cancellation aborts the client tunnel half.
		_ = conn.Close()
		// Ignore close error because context cancellation aborts the upstream tunnel half.
		_ = upConn.Close()
	})
	defer stopCancel()

	type closeWriter interface {
		CloseWrite() error
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		// Ignore copy error because peer shutdown or reset terminates the tunnel.
		_, _ = io.Copy(upConn, conn)
		if cw, ok := upConn.(closeWriter); ok {
			// Ignore CloseWrite error because the upstream peer may already be closed.
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		// Ignore copy error because peer shutdown or reset terminates the tunnel.
		_, _ = io.Copy(conn, upConn)
		if cw, ok := conn.(closeWriter); ok {
			// Ignore CloseWrite error because the client peer may already be closed.
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

// peekTLSClientHelloSNI reads the first TLS record and extracts SNI without consuming it.
func peekTLSClientHelloSNI(r io.Reader) ([]byte, string, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, "", err
	}
	// TLS record type 22 = Handshake.
	if hdr[0] != 22 {
		return nil, "", errors.New("passthrough tunnel requires TLS ClientHello")
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	if recLen <= 0 || recLen > 16384 {
		return nil, "", errors.New("invalid TLS ClientHello record length")
	}
	buf := make([]byte, 5+recLen)
	copy(buf[:5], hdr[:])
	if _, err := io.ReadFull(r, buf[5:]); err != nil {
		return nil, "", err
	}
	var sni string
	// Use crypto/tls Server handshake probe on a dummy one-way conn to parse ClientHello safely.
	probe := tls.Server(&clientHelloProbeConn{r: bytes.NewReader(buf)}, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = hello.ServerName
			return nil, errors.New("probe complete")
		},
	})
	// Ignore handshake error because GetConfigForClient always aborts the probe after reading SNI.
	_ = probe.Handshake()
	return buf, sni, nil
}

type clientHelloProbeConn struct {
	r io.Reader
}

func (c *clientHelloProbeConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *clientHelloProbeConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *clientHelloProbeConn) Close() error                       { return nil }
func (c *clientHelloProbeConn) LocalAddr() net.Addr                { return muxAddr{} }
func (c *clientHelloProbeConn) RemoteAddr() net.Addr               { return muxAddr{} }
func (c *clientHelloProbeConn) SetDeadline(t time.Time) error      { return nil }
func (c *clientHelloProbeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *clientHelloProbeConn) SetWriteDeadline(t time.Time) error { return nil }

func (b *Bridge) handlePlainHTTP(conn net.Conn, br *bufio.Reader, req *http.Request) {
	for {
		scheme := strings.ToLower(req.URL.Scheme)
		if scheme == "" {
			scheme = "http"
		}
		if scheme != "http" {
			writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
			return
		}
		hostTarget := req.URL.Host
		if hostTarget == "" {
			hostTarget = req.Host
		}
		canonHost, port, err := parseHostPortStrict(hostTarget, 80)
		if err != nil {
			writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
			return
		}
		if req.Host != "" {
			hdrHost, hdrPort, hErr := parseHostPortStrict(req.Host, port)
			if hErr != nil || hdrHost != canonHost || hdrPort != port {
				writeSimpleHTTPResponse(conn, http.StatusMisdirectedRequest, proxyDenyBody)
				return
			}
		}
		if b.IsLocked() {
			writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
			return
		}
		streamID := b.registerActiveStream("http", canonHost, port, func() {
			// Ignore close error during stream revocation or lockdown teardown.
			_ = conn.Close()
		})
		if streamID == 0 {
			return
		}
		keepAlive := b.processHTTPRequest(conn, "http", canonHost, port, req)
		b.unregisterActiveStream(streamID)
		if !keepAlive {
			return
		}
		// Ignore deadline error because the subsequent read surfaces any connection failure.
		_ = conn.SetReadDeadline(time.Now().Add(proxyReadHeaderTimeout))
		req, err = readBoundedHTTPRequest(br, proxyMaxHeaderBytes)
		if err != nil {
			return
		}
		// Ignore deadline reset error because later I/O surfaces any closed connection.
		_ = conn.SetReadDeadline(time.Time{})
		if req.Method == http.MethodConnect {
			b.handleConnect(conn, req)
			return
		}
	}
}

func (b *Bridge) processHTTPRequest(conn net.Conn, scheme, canonHost string, port int, req *http.Request) bool {
	defer func() {
		if req.Body != nil {
			// Ignore close error on request body cleanup.
			_ = req.Body.Close()
		}
	}()

	// Reject Upgrade / WebSocket under MITM.
	if req.Header.Get("Upgrade") != "" {
		writeSimpleHTTPResponse(conn, http.StatusNotImplemented, "agbox-proxy: protocol upgrade is not supported\n")
		return false
	}

	rawPath := req.URL.EscapedPath()
	if rawPath == "" {
		rawPath = "/"
	}
	canonPath, err := proxypolicy.NormalizePath(rawPath)
	if err != nil {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		return false
	}

	p, denyAll, sessRules := b.snapshotPolicyAndSession()
	if denyAll {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		return false
	}

	maxBody := p.Limits.MaxRequestBodyBytes
	if maxBody <= 0 {
		maxBody = proxypolicy.DefaultMaxRequestBodyBytes
	}
	var bodyBytes []byte
	if req.Body != nil && req.Body != http.NoBody {
		reqTimeoutSec := p.Limits.RequestTimeoutSec
		if reqTimeoutSec <= 0 {
			reqTimeoutSec = proxypolicy.DefaultRequestTimeoutSec
		}
		// Ignore deadline error because the body read surfaces any connection failure.
		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(reqTimeoutSec) * time.Second))
		limited, rErr := io.ReadAll(io.LimitReader(req.Body, int64(maxBody)+1))
		// Ignore deadline reset error because later I/O surfaces any closed connection.
		_ = conn.SetReadDeadline(time.Time{})
		if rErr != nil {
			writeSimpleHTTPResponse(conn, http.StatusBadRequest, "agbox-proxy: failed to read request body\n")
			return false
		}
		if len(limited) > maxBody {
			writeSimpleHTTPResponse(conn, http.StatusRequestEntityTooLarge, "agbox-proxy: request body exceeds policy limit\n")
			return false
		}
		bodyBytes = limited
	}

	if loc, hit := b.findRequestTripwire(req.Method, canonHost, rawPath, req.URL.RawQuery, req.Header, bodyBytes); hit {
		b.recordTripwireAlert(loc)
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		b.SetLocked(true)
		return false
	}

	evalIn := proxypolicy.EvalInput{
		Scheme:   scheme,
		Method:   req.Method,
		Host:     canonHost,
		Port:     port,
		Path:     canonPath,
		RawQuery: req.URL.RawQuery,
		HasBody:  len(bodyBytes) > 0,
		BodySize: len(bodyBytes),
	}
	dec := proxypolicy.Evaluate(p, evalIn, sessRules)

	reviewResp := dec.ReviewResponse
	if dec.Action == proxypolicy.ActionDeny {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		return false
	}
	if dec.Action == proxypolicy.ActionAsk {
		askCtx, cancel := context.WithTimeout(b.baseCtx(), time.Duration(p.Limits.AskTimeoutSec+p.Limits.DetachHoldSec)*time.Second)
		askDec, ok := b.askBrokerPhase1(askCtx, p, evalIn, dec, req.Header, bodyBytes)
		cancel()
		if !ok || !askDec.Allow {
			writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
			return false
		}
		pAfter, denyAllAfter, sessAfter := b.snapshotPolicyAndSession()
		if denyAllAfter {
			writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
			return false
		}
		reDec := proxypolicy.Evaluate(pAfter, evalIn, sessAfter)
		if reDec.Action == proxypolicy.ActionDeny {
			writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
			return false
		}
		p = pAfter
		dec.AllowPrivateIPs = reDec.AllowPrivateIPs
		dec.AllowLoopback = reDec.AllowLoopback
		if reDec.ReviewResponse {
			reviewResp = true
		}
		if askDec.ReviewResponse {
			reviewResp = true
		}
	}

	// Post-approval: resolve DNS and check SSRF / private IP rules.
	reqCtx, reqCancel := context.WithTimeout(b.baseCtx(), time.Duration(p.Limits.RequestTimeoutSec)*time.Second)
	defer reqCancel()

	dialIP, err := b.resolveAndCheckDialIP(reqCtx, p, scheme, req.Method, canonHost, port, canonPath, dec)
	if err != nil {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		return false
	}

	// Reconstruct a fresh outbound request with exact canonical path and stripped hop-by-hop headers.
	unescapedPath, err := url.PathUnescape(canonPath)
	if err != nil {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		return false
	}
	outURL := &url.URL{
		Scheme:   scheme,
		Host:     formatAuthority(canonHost, port, scheme),
		Path:     unescapedPath,
		RawPath:  canonPath,
		RawQuery: req.URL.RawQuery,
	}
	var outBody io.Reader
	if len(bodyBytes) > 0 {
		outBody = bytes.NewReader(bodyBytes)
	}
	outReq, err := http.NewRequestWithContext(reqCtx, req.Method, outURL.String(), outBody)
	if err != nil {
		writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: build upstream request failed\n")
		return false
	}
	outReq.Host = formatAuthority(canonHost, port, scheme)
	if len(bodyBytes) > 0 {
		outReq.ContentLength = int64(len(bodyBytes))
	}
	copyFilteredHeaders(outReq.Header, req.Header)
	credSwapped, csErr := b.credSwap.ApplyRequest(scheme, canonHost, rawPath, req.URL.RawQuery, outReq.Header, bodyBytes)
	if csErr != nil {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyDenyBody)
		return false
	}
	if reviewResp || credSwapped || b.credSwap.HasHost(canonHost) {
		// Avoid uninspectable compressed payloads when response review or credential swap applies.
		outReq.Header.Del("Accept-Encoding")
	}

	transport := b.getUpstreamTransport(canonHost, dialIP, port, time.Duration(p.Limits.RequestTimeoutSec)*time.Second)

	client := &http.Client{
		Transport: transport,
		Jar:       nil,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, err := client.Do(outReq)
	if err != nil {
		writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: upstream request failed\n")
		return false
	}
	defer func() {
		// Ignore close error on upstream response body cleanup.
		_ = resp.Body.Close()
	}()

	// Reject 101 Switching Protocols upstream responses.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: protocol switching rejected\n")
		return false
	}

	if !reviewResp {
		if credSwapped || b.credSwap.HasHost(canonHost) {
			ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
			if credSwapped && ce != "" && ce != "identity" && bodyAllowedForStatus(resp.StatusCode) && req.Method != http.MethodHead {
				writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: compressed response rejected on credentialed request\n")
				return false
			}
			maxRespBytes := p.Limits.MaxReviewResponseBytes
			if maxRespBytes <= 0 {
				maxRespBytes = proxypolicy.DefaultMaxReviewResponseBytes
			}
			respBody, wasEncoded, rErr := readInspectableResponseBody(resp, maxRespBytes)
			if rErr != nil {
				writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: credentialed response exceeds inspection limits\n")
				return false
			}
			scrubbed, mod, sErr := b.credSwap.ScrubResponse(resp.Header, respBody)
			if sErr != nil {
				writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: upstream response leaked credential in header name\n")
				return false
			}
			if err := writeBufferedHTTPResponse(conn, req.Method, resp, scrubbed, wasEncoded || mod); err != nil {
				return false
			}
			return !req.Close && !resp.Close
		}
		if err := writeStreamingHTTPResponse(conn, req.Method, resp); err != nil {
			return false
		}
		return !req.Close && !resp.Close
	}

	// Phase 2 Response Review.
	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	if credSwapped || b.credSwap.HasHost(canonHost) {
		if _, _, sErr := b.credSwap.ScrubResponse(resp.Header, nil); sErr != nil {
			writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: upstream response leaked credential in header name\n")
			return false
		}
		if isSSE && credSwapped {
			writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: SSE response rejected on credentialed request\n")
			return false
		}
	}
	if isSSE {
		revPayload := &remoteproto.ProxyResponseReviewPayload{
			ReqID:       b.nextReqID(),
			Scheme:      scheme,
			Method:      req.Method,
			Host:        canonHost,
			Port:        port,
			Path:        canonPath,
			StatusCode:  resp.StatusCode,
			Status:      resp.Status,
			ContentType: resp.Header.Get("Content-Type"),
			Headers:     cloneHeaders(resp.Header),
			IsSSE:       true,
			DurationMS:  time.Since(start).Milliseconds(),
		}
		askCtx, askCancel := context.WithTimeout(b.baseCtx(), askTimeoutDuration(p))
		rDec, ok := b.askBrokerPhase2(askCtx, revPayload)
		askCancel()
		if !ok || !rDec.Approve {
			writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyRespDenyBody)
			return false
		}
		// Ignore write error because the SSE connection always closes afterward.
		_ = writeStreamingHTTPResponse(conn, req.Method, resp)
		return false
	}

	maxRespBytes := p.Limits.MaxReviewResponseBytes
	if maxRespBytes <= 0 {
		maxRespBytes = proxypolicy.DefaultMaxReviewResponseBytes
	}
	respBody, wasEncoded, err := readInspectableResponseBody(resp, maxRespBytes)
	if err != nil {
		writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: response cannot be inspected within review limits\n")
		return false
	}

	if credSwapped || b.credSwap.HasHost(canonHost) {
		var sErr error
		respBody, _, sErr = b.credSwap.ScrubResponse(resp.Header, respBody)
		if sErr != nil {
			writeSimpleHTTPResponse(conn, http.StatusBadGateway, "agbox-proxy: upstream response leaked credential in header name\n")
			return false
		}
	}

	redactedCount := 0
	if red, rErr := remoteproto.NewRedactor(p.AutoRedact.AutoRedactEnabled(), p.AutoRedact.ExtraPatterns); rErr == nil {
		respBody, redactedCount = red.RedactBytes(respBody)
	}

	revPayload := &remoteproto.ProxyResponseReviewPayload{
		ReqID:           b.nextReqID(),
		Scheme:          scheme,
		Method:          req.Method,
		Host:            canonHost,
		Port:            port,
		Path:            canonPath,
		StatusCode:      resp.StatusCode,
		Status:          resp.Status,
		ContentType:     resp.Header.Get("Content-Type"),
		Headers:         cloneHeaders(resp.Header),
		BodyB64:         base64.StdEncoding.EncodeToString(respBody),
		BodySize:        len(respBody),
		RedactedCount:   redactedCount,
		DurationMS:      time.Since(start).Milliseconds(),
		RedirectTarget:  resp.Header.Get("Location"),
		OriginalEncoded: wasEncoded,
	}
	askCtx, askCancel := context.WithTimeout(b.baseCtx(), askTimeoutDuration(p))
	rDec, ok := b.askBrokerPhase2(askCtx, revPayload)
	askCancel()
	if !ok || !rDec.Approve {
		writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyRespDenyBody)
		return false
	}
	finalBody := respBody
	if rDec.BodyEdited {
		edited, decErr := base64.StdEncoding.DecodeString(rDec.EditedBodyB64)
		if decErr != nil {
			writeSimpleHTTPResponse(conn, http.StatusForbidden, proxyRespDenyBody)
			return false
		}
		finalBody = edited
	}
	if err := writeBufferedHTTPResponse(conn, req.Method, resp, finalBody, wasEncoded || redactedCount > 0 || rDec.BodyEdited); err != nil {
		return false
	}
	return !req.Close && !resp.Close
}

func readInspectableResponseBody(resp *http.Response, maxBytes int) ([]byte, bool, error) {
	ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	switch ce {
	case "", "identity":
		data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
		if err != nil {
			return nil, false, err
		}
		if len(data) > maxBytes {
			return nil, false, errors.New("response body exceeds review cap")
		}
		return data, false, nil
	case "gzip":
		gz, err := gzip.NewReader(io.LimitReader(resp.Body, int64(maxBytes)+1))
		if err != nil {
			return nil, true, err
		}
		defer func() {
			// Ignore close error on gzip reader cleanup.
			_ = gz.Close()
		}()
		data, err := io.ReadAll(io.LimitReader(gz, int64(maxBytes)+1))
		if err != nil {
			return nil, true, err
		}
		if len(data) > maxBytes {
			return nil, true, errors.New("decompressed gzip response exceeds review cap")
		}
		return data, true, nil
	default:
		return nil, true, fmt.Errorf("unsupported Content-Encoding %q for response review", ce)
	}
}

func askTimeoutDuration(p *proxypolicy.Policy) time.Duration {
	sec := proxypolicy.DefaultAskTimeoutSec
	if p != nil && p.Limits.AskTimeoutSec > 0 {
		sec = p.Limits.AskTimeoutSec
	}
	return time.Duration(sec) * time.Second
}

func (b *Bridge) resolveAndCheckDialIP(ctx context.Context, p *proxypolicy.Policy, scheme, method, canonHost string, port int, canonPath string, dec proxypolicy.Decision) (netip.Addr, error) {
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(canonHost); err == nil {
		addrs = []netip.Addr{ip.Unmap()}
	} else {
		resolved, err := b.lookupIP(ctx, canonHost)
		if err != nil || len(resolved) == 0 {
			return netip.Addr{}, fmt.Errorf("resolve host %q: %w", canonHost, err)
		}
		addrs = resolved
	}

	confirmed := b.snapshotConfirmedIPs()
	var selected netip.Addr
	for _, a := range addrs {
		u := a.Unmap()
		ok, cls := proxypolicy.IsDialIPAllowed(u, dec, confirmed)
		if cls == proxypolicy.IPClassHardBlocked {
			return netip.Addr{}, fmt.Errorf("blocked IP %s (%s)", u, cls)
		}
		if !ok {
			// Private or loopback target: ask attached broker for explicit confirmation.
			askCtx, askCancel := context.WithTimeout(b.baseCtx(), askTimeoutDuration(p))
			allow, sessionAllow := b.askBrokerPrivateIP(askCtx, &remoteproto.ProxyPrivateIPConfirmPayload{
				ReqID:      b.nextReqID(),
				Scheme:     scheme,
				Method:     method,
				Host:       canonHost,
				Port:       port,
				Path:       canonPath,
				ResolvedIP: u.String(),
				IPClass:    string(cls),
			})
			askCancel()
			if !allow {
				return netip.Addr{}, fmt.Errorf("private or loopback IP %s denied", u)
			}
			if sessionAllow {
				b.addConfirmedIP(u.String())
			}
		}
		if !selected.IsValid() {
			selected = u
		}
	}
	if !selected.IsValid() {
		return netip.Addr{}, errors.New("no valid upstream IP resolved")
	}
	return selected, nil
}

func formatAuthority(canonHost string, port int, scheme string) string {
	isDefault := (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
	if addr, err := netip.ParseAddr(canonHost); err == nil && addr.Is6() {
		if isDefault {
			return "[" + canonHost + "]"
		}
		return net.JoinHostPort(canonHost, strconv.Itoa(port))
	}
	if isDefault {
		return canonHost
	}
	return net.JoinHostPort(canonHost, strconv.Itoa(port))
}

func copyFilteredHeaders(dst, src http.Header) {
	connTokens := make(map[string]bool)
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				connTokens[t] = true
			}
		}
	}
	for k, vals := range src {
		low := strings.ToLower(k)
		if hopByHopHeaders[low] || connTokens[low] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func cloneHeaders(h http.Header) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

func writeSimpleHTTPResponse(w io.Writer, status int, body string) {
	text := http.StatusText(status)
	if text == "" {
		text = "Error"
	}
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, text, len(body), body)
	// Ignore write error because the caller always closes the connection after sending this response.
	_, _ = io.WriteString(w, resp)
}

func bodyAllowedForStatus(status int) bool {
	if status >= 100 && status <= 199 {
		return false
	}
	return status != http.StatusNoContent && status != http.StatusNotModified
}

func writeStreamingHTTPResponse(w io.Writer, reqMethod string, resp *http.Response) error {
	out := &http.Response{
		Status:        resp.Status,
		StatusCode:    resp.StatusCode,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          resp.Body,
		ContentLength: resp.ContentLength,
		Close:         resp.Close,
		Request:       &http.Request{Method: reqMethod},
	}
	if resp.ContentLength < 0 && reqMethod != http.MethodHead && bodyAllowedForStatus(resp.StatusCode) {
		out.TransferEncoding = []string{"chunked"}
	}
	copyFilteredHeaders(out.Header, resp.Header)
	return out.Write(w)
}

func writeBufferedHTTPResponse(w io.Writer, reqMethod string, resp *http.Response, body []byte, modified bool) error {
	out := &http.Response{
		Status:        resp.Status,
		StatusCode:    resp.StatusCode,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         resp.Close,
		Request:       &http.Request{Method: reqMethod},
	}
	copyFilteredHeaders(out.Header, resp.Header)
	if modified {
		out.Header.Del("Content-Encoding")
		out.Header.Del("Content-MD5")
		out.Header.Del("ETag")
	}
	out.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return out.Write(w)
}
