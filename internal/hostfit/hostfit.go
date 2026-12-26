// Package hostfit checks whether the host has enough available memory and free
// disk space before starting a microVM or allocating a profile volume.
package hostfit

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// DefaultVMOverheadBytes reserves 256 MiB for host VMM and FUSE overhead.
	DefaultVMOverheadBytes uint64 = 256 * 1024 * 1024
)

// ParseSizeBytes parses a memory or disk size specification such as "2G" or "2048M".
func ParseSizeBytes(spec string) (uint64, error) {
	s := strings.ToUpper(strings.TrimSpace(spec))
	if len(s) < 2 {
		return 0, fmt.Errorf("invalid size %q", spec)
	}
	unit := s[len(s)-1]
	numStr := s[:len(s)-1]
	n, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid size %q", spec)
	}
	switch unit {
	case 'M':
		return n * 1024 * 1024, nil
	case 'G':
		return n * 1024 * 1024 * 1024, nil
	case 'K':
		return n * 1024, nil
	default:
		return 0, fmt.Errorf("unsupported size unit in %q (expected K, M, or G)", spec)
	}
}

// ParseMemAvailableBytes extracts MemAvailable (or MemFree) in bytes from /proc/meminfo text.
func ParseMemAvailableBytes(meminfo string) (uint64, bool) {
	var memFree uint64
	hasFree := false
	for _, line := range strings.Split(meminfo, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "MemAvailable:" {
			if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				return kb * 1024, true
			}
		}
		if fields[0] == "MemFree:" {
			if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				memFree = kb * 1024
				hasFree = true
			}
		}
	}
	return memFree, hasFree
}

// CheckMemoryFit verifies that requestedBytes plus overheadBytes fits in availableBytes.
func CheckMemoryFit(requestedBytes, availableBytes, overheadBytes uint64) error {
	need := requestedBytes + overheadBytes
	if need <= availableBytes {
		return nil
	}
	deficitMiB := (need - availableBytes + (1024*1024 - 1)) / (1024 * 1024)
	reqMiB := requestedBytes / (1024 * 1024)
	ovMiB := overheadBytes / (1024 * 1024)
	availMiB := availableBytes / (1024 * 1024)
	return fmt.Errorf("host memory deficit: sandbox needs %d MiB (+ %d MiB overhead), host has %d MiB available (short by %d MiB)",
		reqMiB, ovMiB, availMiB, deficitMiB)
}

// CheckDiskFit verifies that requiredBytes fits in availableBytes.
func CheckDiskFit(requiredBytes, availableBytes uint64, label string) error {
	if requiredBytes <= availableBytes {
		return nil
	}
	deficitMiB := (requiredBytes - availableBytes + (1024*1024 - 1)) / (1024 * 1024)
	reqMiB := requiredBytes / (1024 * 1024)
	availMiB := availableBytes / (1024 * 1024)
	return fmt.Errorf("host disk deficit on %s: needs %d MiB, host has %d MiB free (short by %d MiB)",
		label, reqMiB, availMiB, deficitMiB)
}

// CheckHostResources inspects /proc/meminfo and statfs for diskPath.
// If host metrics cannot be read, it returns nil so unusual environments are not blocked.
func CheckHostResources(memorySpec, diskPath, diskSpec string) error {
	if memorySpec != "" {
		reqBytes, err := ParseSizeBytes(memorySpec)
		if err != nil {
			return err
		}
		if raw, rErr := os.ReadFile("/proc/meminfo"); rErr == nil {
			if avail, ok := ParseMemAvailableBytes(string(raw)); ok {
				if err := CheckMemoryFit(reqBytes, avail, DefaultVMOverheadBytes); err != nil {
					return err
				}
			}
		}
	}
	if diskPath != "" && diskSpec != "" {
		reqDisk, err := ParseSizeBytes(diskSpec)
		if err != nil {
			return err
		}
		var st unix.Statfs_t
		if sErr := unix.Statfs(diskPath, &st); sErr == nil {
			availDisk := st.Bavail * uint64(st.Bsize)
			if err := CheckDiskFit(reqDisk, availDisk, diskPath); err != nil {
				return err
			}
		}
	}
	return nil
}
