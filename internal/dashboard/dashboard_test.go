package dashboard

import (
	"bytes"
	"context"
	"strings"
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
