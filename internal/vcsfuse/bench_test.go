package vcsfuse

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"agbox/internal/config"
	"golang.org/x/sys/unix"
)

func setupBenchWorkspaceHub(b *testing.B, populate func(srcDir string)) (mntShare string, srcDir string, cleanup func()) {
	b.Helper()
	// Use /tmp (local ext4) for backing and mount dirs so the benchmark measures
	// vcsfuse overhead rather than nested outer-sandbox FUSE latency.
	baseDir, err := os.MkdirTemp("/tmp", "agbox-vcsfuse-bench-*")
	if err != nil {
		b.Fatalf("mkdirtemp: %v", err)
	}
	srcDir = filepath.Join(baseDir, "src")
	mntDir := filepath.Join(baseDir, "mnt")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		_ = os.RemoveAll(baseDir)
		b.Fatalf("mkdir src: %v", err)
	}
	if err := os.MkdirAll(mntDir, 0o700); err != nil {
		_ = os.RemoveAll(baseDir)
		b.Fatalf("mkdir mnt: %v", err)
	}
	if populate != nil {
		populate(srcDir)
	}

	initial := []HubShareConfig{{
		GuestName: "proj",
		HostPath:  srcDir,
		ReadOnly:  false,
		VCSPolicy: config.VCSMask,
	}}
	hub, server, _, err := mountWorkspaceHubWithOptions(mntDir, "", initial, HubOptions{HomeReal: baseDir})
	if err != nil {
		_ = os.RemoveAll(baseDir)
		b.Skipf("mount workspace hub unavailable: %v", err)
	}

	cleanup = func() {
		_ = server.Unmount()
		hub.CloseAll()
		_ = os.RemoveAll(baseDir)
	}
	return filepath.Join(mntDir, "proj"), srcDir, cleanup
}

func BenchmarkWorkspaceHubReaddir(b *testing.B) {
	mntShare, _, cleanup := setupBenchWorkspaceHub(b, func(srcDir string) {
		for i := 0; i < 300; i++ {
			name := fmt.Sprintf("MainActivity_%03d.kt", i)
			if err := os.WriteFile(filepath.Join(srcDir, name), []byte("package app\n"), 0o644); err != nil {
				b.Fatalf("seed file: %v", err)
			}
		}
	})
	defer cleanup()

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		entries, err := os.ReadDir(mntShare)
		if err != nil {
			b.Fatalf("readdir: %v", err)
		}
		if len(entries) != 300 {
			b.Fatalf("got %d entries, want 300", len(entries))
		}
	}
}

func BenchmarkWorkspaceHubStatParallel(b *testing.B) {
	const numFiles = 200
	mntShare, _, cleanup := setupBenchWorkspaceHub(b, func(srcDir string) {
		sub := filepath.Join(srcDir, "app", "src", "main")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			b.Fatalf("mkdir: %v", err)
		}
		for i := 0; i < numFiles; i++ {
			name := fmt.Sprintf("Module_%03d.java", i)
			if err := os.WriteFile(filepath.Join(sub, name), []byte("class M {}\n"), 0o644); err != nil {
				b.Fatalf("seed file: %v", err)
			}
		}
	})
	defer cleanup()

	paths := make([]string, numFiles)
	for i := 0; i < numFiles; i++ {
		paths[i] = filepath.Join(mntShare, "app", "src", "main", fmt.Sprintf("Module_%03d.java", i))
	}

	var counter atomic.Uint64
	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			idx := counter.Add(1) % numFiles
			if _, err := os.Lstat(paths[idx]); err != nil {
				b.Errorf("lstat: %v", err)
				return
			}
		}
	})
}

func BenchmarkWorkspaceHubSmallFileChurn(b *testing.B) {
	mntShare, srcDir, cleanup := setupBenchWorkspaceHub(b, nil)
	defer cleanup()

	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = byte(i)
	}

	runChurn := func(b *testing.B, dir string) {
		var seq atomic.Uint64
		b.ResetTimer()
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			readBuf := make([]byte, 4096)
			for pb.Next() {
				id := seq.Add(1)
				p := filepath.Join(dir, fmt.Sprintf("BuildArtifact_%d.class", id))
				f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
				if err != nil {
					b.Errorf("create: %v", err)
					return
				}
				if _, err := f.Write(payload); err != nil {
					_ = f.Close()
					b.Errorf("write: %v", err)
					return
				}
				if _, err := f.ReadAt(readBuf, 0); err != nil {
					_ = f.Close()
					b.Errorf("readat: %v", err)
					return
				}
				if err := f.Close(); err != nil {
					b.Errorf("close: %v", err)
					return
				}
				if err := os.Remove(p); err != nil {
					b.Errorf("remove: %v", err)
					return
				}
			}
		})
	}

	b.Run("VCSFuse", func(b *testing.B) {
		runChurn(b, mntShare)
	})
	b.Run("DirectLocalExt4", func(b *testing.B) {
		runChurn(b, srcDir)
	})
}

func BenchmarkWorkspaceHubReadWrite64K(b *testing.B) {
	mntShare, _, cleanup := setupBenchWorkspaceHub(b, nil)
	defer cleanup()

	const chunkSize = 64 * 1024
	const fileSize = 4 * 1024 * 1024
	p := filepath.Join(mntShare, "blob.bin")
	data := make([]byte, chunkSize)
	for i := range data {
		data[i] = byte(i * 7)
	}

	b.Run("Write", func(b *testing.B) {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
		if err != nil {
			b.Fatalf("open: %v", err)
		}
		defer func() { _ = f.Close() }()
		b.SetBytes(chunkSize)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			off := int64((i * chunkSize) % fileSize)
			if _, err := f.WriteAt(data, off); err != nil {
				b.Fatalf("writeat: %v", err)
			}
		}
	})

	b.Run("Read", func(b *testing.B) {
		f, err := os.Open(p)
		if err != nil {
			b.Fatalf("open: %v", err)
		}
		defer func() { _ = f.Close() }()
		buf := make([]byte, chunkSize)
		b.SetBytes(chunkSize)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			off := int64((i * chunkSize) % fileSize)
			if _, err := f.ReadAt(buf, off); err != nil {
				b.Fatalf("readat: %v", err)
			}
		}
	})
}

func BenchmarkWorkspaceHubFdatasync(b *testing.B) {
	mntShare, _, cleanup := setupBenchWorkspaceHub(b, nil)
	defer cleanup()

	p := filepath.Join(mntShare, "journal.db")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer func() { _ = f.Close() }()

	page := make([]byte, 4096)
	if _, err := f.Write(page); err != nil {
		b.Fatalf("initial write: %v", err)
	}
	if err := unix.Fdatasync(int(f.Fd())); err != nil {
		b.Fatalf("initial fdatasync: %v", err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		page[0] = byte(i)
		if _, err := f.WriteAt(page, 0); err != nil {
			b.Fatalf("writeat: %v", err)
		}
		if err := unix.Fdatasync(int(f.Fd())); err != nil {
			b.Fatalf("fdatasync: %v", err)
		}
	}
}
