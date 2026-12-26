package dashboard

import (
	"strings"
	"testing"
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
