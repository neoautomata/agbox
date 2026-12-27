package proxybridge

import (
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func BenchmarkMuxSessionThroughput(b *testing.B) {
	const chunkSize = 64 * 1024
	const bufSize = 256 * 1024

	clientSess := NewMuxSession(16)
	serverSess := NewMuxSession(16)
	defer clientSess.Close()
	defer serverSess.Close()

	// Wire clientSess <-> serverSess in memory.
	pump := func(src, dst *MuxSession) {
		buf := make([]byte, bufSize)
		for {
			n, err := src.ReadRx(buf, -1)
			if n > 0 {
				if fErr := dst.FeedTx(buf[:n]); fErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go pump(clientSess, serverSess)
	go pump(serverSess, clientSess)

	cStream, err := clientSess.OpenStream()
	if err != nil {
		b.Fatalf("open stream: %v", err)
	}
	sStream, err := serverSess.AcceptStream()
	if err != nil {
		b.Fatalf("accept stream: %v", err)
	}
	defer func() {
		_ = cStream.Close()
		_ = sStream.Close()
	}()

	payload := make([]byte, chunkSize)
	for i := range payload {
		payload[i] = byte(i)
	}
	recvBuf := make([]byte, chunkSize)

	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	b.SetBytes(chunkSize)
	b.ReportAllocs()
	b.ResetTimer()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < b.N; i++ {
			if _, wErr := cStream.Write(payload); wErr != nil {
				errCh <- wErr
				return
			}
		}
	}()

	for i := 0; i < b.N; i++ {
		if _, rErr := io.ReadFull(sStream, recvBuf); rErr != nil {
			b.Fatalf("readfull: %v", rErr)
		}
	}
	wg.Wait()
	select {
	case wErr := <-errCh:
		b.Fatalf("write: %v", wErr)
	default:
	}
}

func BenchmarkCALeafCertForHostHitParallel(b *testing.B) {
	ca, err := NewEphemeralCA()
	if err != nil {
		b.Fatalf("new ca: %v", err)
	}
	if _, err := ca.LeafCertForHost("api.example.com"); err != nil {
		b.Fatalf("warm cert: %v", err)
	}

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := ca.LeafCertForHost("api.example.com"); err != nil {
				b.Errorf("cert hit: %v", err)
				return
			}
		}
	})
}

func BenchmarkProxyMITMHandshake(b *testing.B) {
	ca, err := NewEphemeralCA()
	if err != nil {
		b.Fatalf("new ca: %v", err)
	}
	leafCert, err := ca.LeafCertForHost("api.example.com")
	if err != nil {
		b.Fatalf("cert: %v", err)
	}

	const canonHost = "api.example.com"
	runBench := func(b *testing.B, buildCfg func() *tls.Config) {
		clientCache := tls.NewLRUClientSessionCache(64)
		clientCfg := &tls.Config{
			ServerName:         canonHost,
			InsecureSkipVerify: true, // Benchmark uses ephemeral test CA without host trust store.
			ClientSessionCache: clientCache,
			MinVersion:         tls.VersionTLS12,
		}
		var resumed int
		b.ResetTimer()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			cConn, sConn := net.Pipe()
			srvTLS := tls.Server(sConn, buildCfg())
			cliTLS := tls.Client(cConn, clientCfg)

			done := make(chan error, 1)
			go func() {
				_ = srvTLS.SetDeadline(time.Now().Add(5 * time.Second))
				if err := srvTLS.Handshake(); err != nil {
					_ = sConn.Close()
					done <- err
					return
				}
				var buf [1]byte
				if _, err := srvTLS.Read(buf[:]); err == nil {
					_, _ = srvTLS.Write(buf[:])
				}
				_ = sConn.Close()
				done <- nil
			}()

			_ = cliTLS.SetDeadline(time.Now().Add(5 * time.Second))
			cErr := cliTLS.Handshake()
			if cErr == nil {
				if cliTLS.ConnectionState().DidResume {
					resumed++
				}
				_, cErr = cliTLS.Write([]byte{'x'})
				if cErr == nil {
					var ack [1]byte
					_, cErr = cliTLS.Read(ack[:])
				}
			}
			_ = cConn.Close()
			sErr := <-done
			if cErr != nil {
				b.Fatalf("client handshake: %v", cErr)
			}
			if sErr != nil {
				b.Fatalf("server handshake: %v", sErr)
			}
		}
		b.ReportMetric(float64(resumed)/float64(b.N), "resumed_ratio")
	}

	b.Run("FreshTicketPerConn", func(b *testing.B) {
		runBench(b, func() *tls.Config {
			return &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{*leafCert},
				NextProtos:   []string{"http/1.1"},
			}
		})
	})
	b.Run("SharedEphemeralTicket", func(b *testing.B) {
		bridge := &Bridge{ca: ca}
		runBench(b, func() *tls.Config {
			return bridge.mitmServerTLSConfig(canonHost, leafCert)
		})
	})
}
