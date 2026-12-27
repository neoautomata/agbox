package proxybridge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	leafCertCacheMax      = 256
	leafCertValidity      = 24 * time.Hour
	leafCertRenewWindow   = 1 * time.Hour
	leafMintRatePerSecond = 10
	leafMintBurst         = 20
)

// EphemeralCA holds an in-memory per-sandbox ECDSA P-256 Root CA and
// a shared per-sandbox ECDSA leaf keypair for fast, DoS-resistant MITM leaf minting.
type EphemeralCA struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caPEM     []byte
	leafKey   *ecdsa.PrivateKey
	ticketKey [32]byte

	mu         sync.RWMutex
	cache      map[string]*cachedLeaf
	order      []string
	inFlight   map[string]*leafMintCall
	tokens     float64
	lastRefill time.Time
}

type leafMintCall struct {
	done chan struct{}
	cert *tls.Certificate
	err  error
}

type cachedLeaf struct {
	cert     *tls.Certificate
	notAfter time.Time
}

// NewEphemeralCA generates an in-memory per-sandbox Root CA and leaf keypair.
func NewEphemeralCA() (*EphemeralCA, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral CA key: %w", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "agbox-ephemeral-proxy-ca",
			Organization: []string{"agbox"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("sign ephemeral CA certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral CA certificate: %w", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	var ticketKey [32]byte
	if _, err := rand.Read(ticketKey[:]); err != nil {
		return nil, fmt.Errorf("generate TLS ticket key: %w", err)
	}
	return &EphemeralCA{
		caCert:     parsed,
		caKey:      caKey,
		caPEM:      caPEM,
		leafKey:    leafKey,
		ticketKey:  ticketKey,
		cache:      make(map[string]*cachedLeaf, leafCertCacheMax),
		inFlight:   make(map[string]*leafMintCall),
		tokens:     leafMintBurst,
		lastRefill: now,
	}, nil
}

// SessionTicketKey returns the per-sandbox ephemeral TLS session ticket key.
func (c *EphemeralCA) SessionTicketKey() [32]byte {
	return c.ticketKey
}

// CertPEM returns the public PEM certificate bytes safe to expose to the guest.
func (c *EphemeralCA) CertPEM() []byte {
	out := make([]byte, len(c.caPEM))
	copy(out, c.caPEM)
	return out
}

func (c *EphemeralCA) touchLRULocked(host string) {
	for i, h := range c.order {
		if h == host {
			if i == len(c.order)-1 {
				return
			}
			copy(c.order[i:], c.order[i+1:])
			c.order[len(c.order)-1] = host
			return
		}
	}
	c.order = append(c.order, host)
}

// LeafCertForHost returns a cached or freshly minted leaf certificate for canonicalHost.
func (c *EphemeralCA) LeafCertForHost(canonicalHost string) (*tls.Certificate, error) {
	if canonicalHost == "" {
		return nil, errors.New("canonical host must not be empty")
	}
	now := time.Now().UTC()

	c.mu.RLock()
	if entry, ok := c.cache[canonicalHost]; ok && now.Add(leafCertRenewWindow).Before(entry.notAfter) {
		cert := entry.cert
		atTail := len(c.order) > 0 && c.order[len(c.order)-1] == canonicalHost
		c.mu.RUnlock()
		if atTail {
			return cert, nil
		}
		c.mu.Lock()
		c.touchLRULocked(canonicalHost)
		c.mu.Unlock()
		return cert, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	if entry, ok := c.cache[canonicalHost]; ok && now.Add(leafCertRenewWindow).Before(entry.notAfter) {
		c.touchLRULocked(canonicalHost)
		cert := entry.cert
		c.mu.Unlock()
		return cert, nil
	}
	if call, ok := c.inFlight[canonicalHost]; ok {
		c.mu.Unlock()
		<-call.done
		return call.cert, call.err
	}
	// Token-bucket rate limit leaf minting to prevent CPU DoS.
	elapsed := now.Sub(c.lastRefill).Seconds()
	if elapsed > 0 {
		c.tokens += elapsed * leafMintRatePerSecond
		if c.tokens > leafMintBurst {
			c.tokens = leafMintBurst
		}
		c.lastRefill = now
	}
	if c.tokens < 1.0 {
		c.mu.Unlock()
		return nil, errors.New("certificate minting rate limit exceeded")
	}
	c.tokens -= 1.0
	call := &leafMintCall{done: make(chan struct{})}
	c.inFlight[canonicalHost] = call
	c.mu.Unlock()

	tlsCert, notAfter, err := c.mintLeafCert(canonicalHost, now)

	c.mu.Lock()
	delete(c.inFlight, canonicalHost)
	if err == nil {
		if _, existed := c.cache[canonicalHost]; !existed {
			if len(c.order) >= leafCertCacheMax {
				evict := c.order[0]
				c.order = c.order[1:]
				delete(c.cache, evict)
			}
			c.order = append(c.order, canonicalHost)
		} else {
			c.touchLRULocked(canonicalHost)
		}
		c.cache[canonicalHost] = &cachedLeaf{cert: tlsCert, notAfter: notAfter}
	}
	call.cert = tlsCert
	call.err = err
	close(call.done)
	c.mu.Unlock()
	return tlsCert, err
}

func (c *EphemeralCA) mintLeafCert(canonicalHost string, now time.Time) (*tls.Certificate, time.Time, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	notAfter := now.Add(leafCertValidity)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: canonicalHost,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	if addr, err := netip.ParseAddr(canonicalHost); err == nil {
		tmpl.IPAddresses = []net.IP{net.IP(addr.Unmap().AsSlice())}
	} else {
		tmpl.DNSNames = []string{canonicalHost}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.caCert, &c.leafKey.PublicKey, c.caKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sign leaf certificate for %q: %w", canonicalHost, err)
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, c.caCert.Raw},
		PrivateKey:  c.leafKey,
	}
	return tlsCert, notAfter, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	return n, nil
}
