package hostfit

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestParseSizeBytes(t *testing.T) {
	cases := []struct {
		in   string
		want uint64
	}{
		{"512M", 512 * 1024 * 1024},
		{"2G", 2 * 1024 * 1024 * 1024},
		{"1024K", 1024 * 1024},
	}
	for _, tc := range cases {
		got, err := ParseSizeBytes(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseSizeBytes(%q) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "0G", "2T", "abc"} {
		if _, err := ParseSizeBytes(bad); err == nil {
			t.Errorf("ParseSizeBytes(%q): expected error, got nil", bad)
		}
	}
}

func TestParseMemAvailableBytes(t *testing.T) {
	sample := "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:    8192000 kB\n"
	got, ok := ParseMemAvailableBytes(sample)
	if !ok || got != 8192000*1024 {
		t.Fatalf("ParseMemAvailableBytes = (%d, %t), want (%d, true)", got, ok, uint64(8192000*1024))
	}
}

func TestCheckMemoryAndDiskFit(t *testing.T) {
	const mib = 1024 * 1024
	if err := CheckMemoryFit(2048*mib, 4096*mib, 256*mib); err != nil {
		t.Fatalf("expected memory fit, got: %v", err)
	}
	if err := CheckMemoryFit(4096*mib, 2048*mib, 256*mib); err == nil || !strings.Contains(err.Error(), "short by 2304 MiB") {
		t.Fatalf("expected deficit error, got: %v", err)
	}

	if err := CheckDiskFit(1024*mib, 2048*mib, "/data"); err != nil {
		t.Fatalf("expected disk fit, got: %v", err)
	}
	if err := CheckDiskFit(2048*mib, 512*mib, "/data"); err == nil || !strings.Contains(err.Error(), "short by 1536 MiB") {
		t.Fatalf("expected disk deficit error, got: %v", err)
	}
}

func TestParseMemAvailableFallbackAndHostCheck(t *testing.T) {
	freeOnly := "MemTotal: 4096000 kB\nMemFree: 512000 kB\n"
	got, ok := ParseMemAvailableBytes(freeOnly)
	if !ok || got != 512000*1024 {
		t.Fatalf("MemFree fallback = (%d, %t), want (%d, true)", got, ok, uint64(512000*1024))
	}
	if _, ok := ParseMemAvailableBytes("corrupt\n"); ok {
		t.Fatal("expected ok=false for corrupt meminfo")
	}

	dir := t.TempDir()
	if err := CheckHostResources("1M", dir, "1M"); err != nil {
		t.Fatalf("expected 1M fit on temp dir, got: %v", err)
	}
	if err := CheckHostResources("", dir, "999999999G"); err == nil || !strings.Contains(err.Error(), "host disk deficit") {
		t.Fatalf("expected disk deficit for huge size, got: %v", err)
	}
}

func TestUint64OverflowProtection(t *testing.T) {
	// ParseSizeBytes rejects values that overflow uint64.
	overflowSpecs := []string{
		fmt.Sprintf("%dK", uint64(math.MaxUint64)/1024+1),
		fmt.Sprintf("%dM", uint64(math.MaxUint64)/(1024*1024)+1),
		fmt.Sprintf("%dG", uint64(math.MaxUint64)/(1024*1024*1024)+1),
	}
	for _, spec := range overflowSpecs {
		if _, err := ParseSizeBytes(spec); err == nil || !strings.Contains(err.Error(), "overflows") {
			t.Errorf("ParseSizeBytes(%q) = %v, want overflow error", spec, err)
		}
	}
	maxValidK := fmt.Sprintf("%dK", uint64(math.MaxUint64)/1024)
	if got, err := ParseSizeBytes(maxValidK); err != nil || got != (uint64(math.MaxUint64)/1024)*1024 {
		t.Fatalf("ParseSizeBytes(%q) = (%d, %v), want exact max", maxValidK, got, err)
	}

	// ParseMemAvailableBytes ignores overflowing kB counts.
	overflowKB := fmt.Sprintf("MemAvailable: %d kB\nMemFree: %d kB\n",
		uint64(math.MaxUint64)/1024+1, uint64(math.MaxUint64)/1024+1)
	if _, ok := ParseMemAvailableBytes(overflowKB); ok {
		t.Fatal("expected ParseMemAvailableBytes to reject overflowing kB values")
	}

	// CheckMemoryFit rejects requestedBytes + overheadBytes overflow.
	if err := CheckMemoryFit(math.MaxUint64-1024, math.MaxUint64, DefaultVMOverheadBytes); err == nil || !strings.Contains(err.Error(), "host memory deficit") {
		t.Fatalf("CheckMemoryFit overflow = %v, want host memory deficit error", err)
	}

	// CheckMemoryFit ceiling MiB does not overflow when diff is near MaxUint64.
	if err := CheckMemoryFit(math.MaxUint64-DefaultVMOverheadBytes, 0, DefaultVMOverheadBytes); err == nil || !strings.Contains(err.Error(), "short by 17592186044416 MiB") {
		t.Fatalf("CheckMemoryFit max diff = %v, want exact ceiling MiB", err)
	}

	// CheckDiskFit ceiling MiB does not overflow when diff is MaxUint64.
	if err := CheckDiskFit(math.MaxUint64, 0, "/data"); err == nil || !strings.Contains(err.Error(), "short by 17592186044416 MiB") {
		t.Fatalf("CheckDiskFit max diff = %v, want exact ceiling MiB", err)
	}
}
