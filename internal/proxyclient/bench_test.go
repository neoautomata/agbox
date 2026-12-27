package proxyclient

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"agbox/internal/proxybridge"
)

func BenchmarkForwardTCPToMux(b *testing.B) {
	const chunkSize = 64 * 1024

	clientSess := proxybridge.NewMuxSession(16)
	serverSess := proxybridge.NewMuxSession(16)
	defer clientSess.Close()
	defer serverSess.Close()

	// Simulate the proxyclient mux/tx and mux/rx pump with counting.
	var txOps, rxOps atomic.Int64
	pump := func(src, dst *proxybridge.MuxSession, counter *atomic.Int64, bufSize int) {
		buf := make([]byte, bufSize)
		for {
			n, err := src.ReadRx(buf, -1)
			if n > 0 {
				counter.Add(1)
				if fErr := dst.FeedTx(buf[:n]); fErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go pump(clientSess, serverSess, &txOps, muxPumpBufSize)
	go pump(serverSess, clientSess, &rxOps, muxPumpBufSize)

	cConn, sConn := net.Pipe()
	go forwardTCPToMux(sConn, clientSess)

	srvStream, err := serverSess.AcceptStream()
	if err != nil {
		b.Fatalf("accept stream: %v", err)
	}
	defer func() {
		_ = cConn.Close()
		_ = srvStream.Close()
	}()

	payload := make([]byte, chunkSize)
	for i := range payload {
		payload[i] = byte(i)
	}
	recvBuf := make([]byte, chunkSize)

	txOps.Store(0)
	rxOps.Store(0)

	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	b.SetBytes(chunkSize)
	b.ReportAllocs()
	b.ResetTimer()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < b.N; i++ {
			if _, wErr := cConn.Write(payload); wErr != nil {
				errCh <- wErr
				return
			}
		}
	}()

	for i := 0; i < b.N; i++ {
		if _, rErr := io.ReadFull(srvStream, recvBuf); rErr != nil {
			b.Fatalf("readfull: %v", rErr)
		}
	}
	wg.Wait()
	b.StopTimer()
	select {
	case wErr := <-errCh:
		b.Fatalf("write: %v", wErr)
	default:
	}
	b.ReportMetric(float64(txOps.Load())/float64(b.N), "tx_ops/64K")
}
