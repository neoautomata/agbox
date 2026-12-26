package dashboard

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRenderDashboardFrame(t *testing.T) {
	snap := Snapshot{
		Timestamp:      "2026-12-26T09:00:00Z",
		BaseSnapshot:   "agbox:v1",
		BaseAgent:      "both",
		TripwireTokens: 2,
		Sandboxes: []SandboxEntry{
			{
				Name:           "agbox-myapp",
				State:          "running",
				Agent:          "opencode",
				Mode:           "tui",
				CPUs:           "2",
				Memory:         "4G",
				Shares:         1,
				ShareNames:     []string{"myapp"},
				ProxyActive:    true,
				ProxyLocked:    true,
				ProxyCredSwaps: 1,
				TripwireAlert:  "time=2026-12-26T08:59:00Z location=proxy request body",
			},
		},
	}

	out := Render(snap, 0, "Locked proxy egress", false)
	for _, want := range []string{
		"agbox dashboard",
		"agbox:v1 (both)",
		"agbox-myapp",
		"LOCKED",
		"TRIPWIRE",
		"cred_swaps=1",
		"Locked proxy egress",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dashboard output missing %q:\n%s", want, out)
		}
	}
}

func TestDashboardInteractiveRunLoopAndEmptyRender(t *testing.T) {
	empty := Render(Snapshot{
		Timestamp: "2026-12-26T09:00:00Z",
		Services:  []ServiceEntry{{Name: "agbox@work", Active: "active", Enabled: "enabled"}},
	}, 0, "", true)
	if !strings.Contains(empty, "No active or suspended sandboxes") || !strings.Contains(empty, "agbox@work") {
		t.Fatalf("unexpected empty dashboard render:\n%s", empty)
	}

	var lockedCalls []string
	var stoppedCalls []string
	fetchCalls := 0
	var out bytes.Buffer
	// Sequence: j (move to sb-2), k (back to sb-1), l (lock sb-1), r (refresh), s (stop sb-1), q (quit).
	in := strings.NewReader("jklrsq")

	err := Run(context.Background(), Config{
		Fetch: func(_ context.Context) (Snapshot, error) {
			fetchCalls++
			return Snapshot{
				Timestamp: "2026-12-26T09:00:00Z",
				Sandboxes: []SandboxEntry{
					{Name: "agbox-one", State: "running", ProxyActive: true, ProxyLocked: false},
					{Name: "agbox-two", State: "suspended"},
				},
			}, nil
		},
		ToggleProxyLock: func(sb string, lock bool) error {
			if lock {
				lockedCalls = append(lockedCalls, sb)
			}
			return nil
		},
		StopSandbox: func(_ context.Context, sb string) error {
			stoppedCalls = append(stoppedCalls, sb)
			return nil
		},
		Stdin:           in,
		Stdout:          &out,
		RefreshInterval: time.Hour,
		Color:           false,
	})
	if err != nil {
		t.Fatalf("dashboard Run failed: %v", err)
	}
	if len(lockedCalls) != 1 || lockedCalls[0] != "agbox-one" {
		t.Fatalf("lockedCalls = %v, want [agbox-one]", lockedCalls)
	}
	if len(stoppedCalls) != 1 || stoppedCalls[0] != "agbox-one" {
		t.Fatalf("stoppedCalls = %v, want [agbox-one]", stoppedCalls)
	}
	if fetchCalls < 3 {
		t.Fatalf("expected multiple fetch calls, got %d", fetchCalls)
	}
}

func TestRenderSanitizesANSIAndControlChars(t *testing.T) {
	snap := Snapshot{
		Timestamp: "2026-12-26T09:00:00Z",
		Sandboxes: []SandboxEntry{
			{
				Name:          "agbox-sec",
				State:         "running",
				TripwireAlert: "\x1b[31mFAKE\x1b[0m\x1b]0;pwned\x07\x1b]8;;https://evil\x1b\\link\r\n\x00\u009b2Jalert",
			},
		},
	}
	status := "ok\x1b[2J\x1b[H\x1b]52;c;ZGF0YQ==\x07\n\x7fstatus"
	out := Render(snap, 0, status, false)

	for _, forbidden := range []string{"\x1b", "\x07", "\x00", "\x7f", "\u009b", "pwned", "https://evil", "ZGF0YQ=="} {
		if strings.Contains(out, forbidden) {
			t.Errorf("rendered output retained forbidden sequence %q:\n%q", forbidden, out)
		}
	}
	if !strings.Contains(out, "Tripwire alert: FAKElinkalert\n") {
		t.Errorf("sanitized tripwire alert missing expected text:\n%s", out)
	}
	if !strings.Contains(out, "okstatus\n") {
		t.Errorf("sanitized status message missing expected text:\n%s", out)
	}
}

func TestRunClampsSelectedWhenSandboxesShrink(t *testing.T) {
	snaps := []Snapshot{
		{
			Timestamp: "2026-12-26T09:00:00Z",
			Sandboxes: []SandboxEntry{
				{Name: "agbox-one", State: "running", ProxyActive: true},
				{Name: "agbox-two", State: "running", ProxyActive: true},
			},
		},
		{
			Timestamp: "2026-12-26T09:00:01Z",
			Sandboxes: []SandboxEntry{
				{Name: "agbox-one", State: "running", ProxyActive: true},
			},
		},
		{
			Timestamp: "2026-12-26T09:00:02Z",
			Sandboxes: nil,
		},
	}
	fetchIdx := 0
	var locked []string
	var out bytes.Buffer
	// Select index 1, shrink to 1 item, lock agbox-one, shrink to 0, test no-ops, and quit.
	err := Run(context.Background(), Config{
		Fetch: func(_ context.Context) (Snapshot, error) {
			if fetchIdx >= len(snaps) {
				return snaps[len(snaps)-1], nil
			}
			s := snaps[fetchIdx]
			fetchIdx++
			return s, nil
		},
		ToggleProxyLock: func(sb string, _ bool) error {
			locked = append(locked, sb)
			return nil
		},
		StopSandbox: func(_ context.Context, _ string) error {
			t.Errorf("StopSandbox should not run when list is empty")
			return nil
		},
		Stdin:           strings.NewReader("jrlsq"),
		Stdout:          &out,
		RefreshInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if len(locked) != 1 || locked[0] != "agbox-one" {
		t.Fatalf("locked = %v, want [agbox-one]", locked)
	}
}

func TestRunFileStdinExitsCleanlyOnContextCancel(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	defer func() {
		// Ignore close error during test pipe read-end cleanup.
		_ = r.Close()
		// Ignore close error during test pipe write-end cleanup.
		_ = w.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fetched := make(chan struct{})
	var fetchOnce sync.Once

	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Config{
			Fetch: func(_ context.Context) (Snapshot, error) {
				fetchOnce.Do(func() { close(fetched) })
				return Snapshot{Timestamp: "2026-12-26T09:00:00Z"}, nil
			},
			Stdin:           r,
			Stdout:          &out,
			RefreshInterval: time.Hour,
		})
	}()

	<-fetched
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit cleanly after context cancel with open pipe stdin")
	}
}
