// Package dashboard renders a unified terminal dashboard for agbox sandboxes,
// shares, proxy bridges, remote bridges, services, and tripwire alerts.
package dashboard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// SandboxEntry summarizes one sandbox for the dashboard and JSON status output.
type SandboxEntry struct {
	Name           string   `json:"name"`
	State          string   `json:"state"`
	Agent          string   `json:"agent,omitempty"`
	Mode           string   `json:"mode,omitempty"`
	CPUs           string   `json:"cpus,omitempty"`
	Memory         string   `json:"memory,omitempty"`
	Shares         int      `json:"shares"`
	ShareNames     []string `json:"share_names,omitempty"`
	ProxyActive    bool     `json:"proxy_active,omitempty"`
	ProxyAttached  bool     `json:"proxy_attached,omitempty"`
	ProxyLocked    bool     `json:"proxy_locked,omitempty"`
	ProxyStreams   int      `json:"proxy_active_streams,omitempty"`
	ProxyCredSwaps int      `json:"proxy_cred_swaps,omitempty"`
	RemoteActive   bool     `json:"remote_active,omitempty"`
	RemoteAttached bool     `json:"remote_attached,omitempty"`
	TripwireAlert  string   `json:"tripwire_alert,omitempty"`
}

// ServiceEntry summarizes one systemd user service.
type ServiceEntry struct {
	Name    string `json:"name"`
	Active  string `json:"active"`
	Enabled string `json:"enabled"`
}

// Snapshot holds one point-in-time view of all agbox host state.
type Snapshot struct {
	Timestamp      string         `json:"timestamp"`
	BaseSnapshot   string         `json:"base_snapshot,omitempty"`
	BaseAgent      string         `json:"base_agent,omitempty"`
	Sandboxes      []SandboxEntry `json:"sandboxes"`
	Profiles       []string       `json:"profiles,omitempty"`
	Services       []ServiceEntry `json:"services,omitempty"`
	TripwireTokens int            `json:"tripwire_tokens"`
}

// Config wires side effects for the interactive dashboard loop.
type Config struct {
	Fetch           func(ctx context.Context) (Snapshot, error)
	ToggleProxyLock func(sandbox string, lock bool) error
	StopSandbox     func(ctx context.Context, sandbox string) error
	Stdin           io.Reader
	Stdout          io.Writer
	RefreshInterval time.Duration
	Color           bool
}

// Render formats Snapshot as a single terminal frame.
func Render(snap Snapshot, selected int, statusMsg string, color bool) string {
	var sb strings.Builder
	bold, dim, red, green, yellow, reset := "", "", "", "", "", ""
	if color {
		bold = "\x1b[1m"
		dim = "\x1b[2m"
		red = "\x1b[31m"
		green = "\x1b[32m"
		yellow = "\x1b[33m"
		reset = "\x1b[0m"
	}

	fmt.Fprintf(&sb, "%sagbox dashboard%s  %s%s%s\n", bold, reset, dim, snap.Timestamp, reset)
	baseDesc := "none"
	if snap.BaseSnapshot != "" {
		baseDesc = snap.BaseSnapshot
		if snap.BaseAgent != "" {
			baseDesc += " (" + snap.BaseAgent + ")"
		}
	}
	fmt.Fprintf(&sb, "Base: %s  |  Sandboxes: %d  |  Profiles: %d  |  Services: %d  |  Tripwire tokens: %d\n",
		baseDesc, len(snap.Sandboxes), len(snap.Profiles), len(snap.Services), snap.TripwireTokens)
	sb.WriteString(strings.Repeat("-", 88) + "\n")

	if len(snap.Sandboxes) == 0 {
		sb.WriteString("No active or suspended sandboxes.\n")
	} else {
		fmt.Fprintf(&sb, "  %-22s %-10s %-10s %-8s %-14s %-12s %s\n",
			"SANDBOX", "STATE", "AGENT", "SHARES", "PROXY", "REMOTE", "ALERTS")
		if selected < 0 {
			selected = 0
		}
		if selected >= len(snap.Sandboxes) {
			selected = len(snap.Sandboxes) - 1
		}
		for i, item := range snap.Sandboxes {
			cursor := " "
			if i == selected {
				cursor = ">"
			}
			stateStr := item.State
			switch item.State {
			case "running":
				stateStr = green + item.State + reset
			case "suspended":
				stateStr = yellow + item.State + reset
			}
			proxyStr := "off"
			if item.ProxyActive {
				if item.ProxyLocked {
					proxyStr = red + "LOCKED" + reset
				} else if item.ProxyAttached {
					proxyStr = green + "attached" + reset
				} else {
					proxyStr = "ready"
				}
			}
			remoteStr := "off"
			if item.RemoteActive {
				if item.RemoteAttached {
					remoteStr = green + "attached" + reset
				} else {
					remoteStr = "ready"
				}
			}
			alertStr := "-"
			if item.TripwireAlert != "" {
				alertStr = red + "TRIPWIRE" + reset
			}
			fmt.Fprintf(&sb, "%s %-22s %-10s %-10s %-8d %-14s %-12s %s\n",
				cursor, item.Name, stateStr, defaultDash(item.Agent), item.Shares, proxyStr, remoteStr, alertStr)
		}

		sel := snap.Sandboxes[selected]
		sb.WriteString(strings.Repeat("-", 88) + "\n")
		fmt.Fprintf(&sb, "%sSelected:%s %s (%s, %s vCPU, %s RAM, mode=%s)\n",
			bold, reset, sel.Name, sel.State, defaultDash(sel.CPUs), defaultDash(sel.Memory), defaultDash(sel.Mode))
		if len(sel.ShareNames) > 0 {
			fmt.Fprintf(&sb, "  Shares: %s\n", strings.Join(sel.ShareNames, ", "))
		}
		if sel.ProxyActive {
			fmt.Fprintf(&sb, "  Proxy: streams=%d cred_swaps=%d locked=%t\n",
				sel.ProxyStreams, sel.ProxyCredSwaps, sel.ProxyLocked)
		}
		if sel.TripwireAlert != "" {
			fmt.Fprintf(&sb, "  %sTripwire alert:%s %s\n", red, reset, sanitizeTerminalText(sel.TripwireAlert))
		}
	}

	if len(snap.Services) > 0 {
		sb.WriteString(strings.Repeat("-", 88) + "\n")
		sb.WriteString("Services:\n")
		for _, svc := range snap.Services {
			fmt.Fprintf(&sb, "  %-24s active=%-10s enabled=%s\n", svc.Name, svc.Active, svc.Enabled)
		}
	}

	sb.WriteString(strings.Repeat("-", 88) + "\n")
	if cleanMsg := sanitizeTerminalText(statusMsg); cleanMsg != "" {
		fmt.Fprintf(&sb, "%s%s%s\n", yellow, cleanMsg, reset)
	}
	sb.WriteString("[j/k] select  [l] lock/unlock proxy  [s] stop sandbox  [r] refresh  [q] quit\n")
	return sb.String()
}

// sanitizeTerminalText removes ANSI escape sequences and control characters from terminal output.
func sanitizeTerminalText(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			i = skipEscapeSequence(s, i)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if r == 0x9b {
			i = skipCSIParams(s, i+size)
			continue
		}
		if r == 0x9d {
			i = skipOSCBody(s, i+size)
			continue
		}
		if unicode.IsControl(r) {
			i += size
			continue
		}
		sb.WriteRune(r)
		i += size
	}
	return sb.String()
}

func skipEscapeSequence(s string, i int) int {
	if i+1 >= len(s) {
		return len(s)
	}
	switch s[i+1] {
	case '[':
		return skipCSIParams(s, i+2)
	case ']', 'P', 'X', '^', '_':
		return skipOSCBody(s, i+2)
	default:
		if s[i+1] >= 0x20 && s[i+1] <= 0x7e {
			return i + 2
		}
		return i + 1
	}
}

func skipCSIParams(s string, i int) int {
	for i < len(s) && s[i] >= 0x20 && s[i] <= 0x3f {
		i++
	}
	if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7e {
		i++
	}
	return i
}

func skipOSCBody(s string, i int) int {
	for i < len(s) {
		if s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 2
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9c {
			return i + size
		}
		i += size
	}
	return len(s)
}

func defaultDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// Run starts the interactive raw-TTY dashboard loop until the user quits or ctx cancels.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Fetch == nil {
		return fmt.Errorf("dashboard fetch function is required")
	}
	if cfg.Stdout == nil {
		cfg.Stdout = os.Stdout
	}
	if cfg.Stdin == nil {
		cfg.Stdin = os.Stdin
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 2 * time.Second
	}

	// Raw mode is optional when stdin is not a terminal.
	restore, _ := makeRawStdin(cfg.Stdin)
	if restore != nil {
		defer restore()
	}

	done := make(chan struct{})
	readerDone := make(chan struct{})
	_, isFile := cfg.Stdin.(*os.File)
	defer func() {
		close(done)
		if isFile {
			<-readerDone
		}
	}()

	keyCh := make(chan byte, 16)
	go readKeys(ctx, done, readerDone, cfg.Stdin, keyCh)

	selected := 0
	statusMsg := ""
	snap, err := cfg.Fetch(ctx)
	if err != nil {
		return err
	}
	clampSelected := func() {
		if len(snap.Sandboxes) == 0 {
			selected = 0
			return
		}
		if selected < 0 {
			selected = 0
		}
		if selected >= len(snap.Sandboxes) {
			selected = len(snap.Sandboxes) - 1
		}
	}
	clampSelected()

	draw := func() {
		// Terminal frame writes are best-effort during interactive rendering.
		_, _ = io.WriteString(cfg.Stdout, "\x1b[2J\x1b[H"+Render(snap, selected, statusMsg, cfg.Color))
	}
	draw()

	ticker := time.NewTicker(cfg.RefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if next, fErr := cfg.Fetch(ctx); fErr == nil {
				snap = next
				clampSelected()
			}
			draw()
		case b, ok := <-keyCh:
			if !ok {
				return nil
			}
			statusMsg = ""
			switch b {
			case 'q', 'Q', 3: // Ctrl-C
				// Exit newline write is best-effort on terminal shutdown.
				_, _ = io.WriteString(cfg.Stdout, "\n")
				return nil
			case 'j', 'B': // j or Down arrow tail
				if selected < len(snap.Sandboxes)-1 {
					selected++
				}
			case 'k', 'A': // k or Up arrow tail
				if selected > 0 {
					selected--
				}
			case 'r', 'R':
				if next, fErr := cfg.Fetch(ctx); fErr == nil {
					snap = next
					clampSelected()
					statusMsg = "Refreshed."
				} else {
					statusMsg = "Refresh failed: " + fErr.Error()
				}
			case 'l', 'L':
				if len(snap.Sandboxes) > 0 && selected < len(snap.Sandboxes) && cfg.ToggleProxyLock != nil {
					sbx := snap.Sandboxes[selected]
					if !sbx.ProxyActive {
						statusMsg = "Proxy is not active on " + sbx.Name
					} else if tErr := cfg.ToggleProxyLock(sbx.Name, !sbx.ProxyLocked); tErr != nil {
						statusMsg = "Toggle proxy lock failed: " + tErr.Error()
					} else {
						if sbx.ProxyLocked {
							statusMsg = "Unlocked proxy egress on " + sbx.Name
						} else {
							statusMsg = "Locked proxy egress on " + sbx.Name
						}
						if next, fErr := cfg.Fetch(ctx); fErr == nil {
							snap = next
							clampSelected()
						}
					}
				}
			case 's', 'S':
				if len(snap.Sandboxes) > 0 && selected < len(snap.Sandboxes) && cfg.StopSandbox != nil {
					sbx := snap.Sandboxes[selected]
					if sErr := cfg.StopSandbox(ctx, sbx.Name); sErr != nil {
						statusMsg = "Stop failed: " + sErr.Error()
					} else {
						statusMsg = "Stopped " + sbx.Name
						if next, fErr := cfg.Fetch(ctx); fErr == nil {
							snap = next
							clampSelected()
						}
					}
				}
			}
			draw()
		}
	}
}

func readKeys(ctx context.Context, done <-chan struct{}, readerDone chan<- struct{}, r io.Reader, keyCh chan<- byte) {
	defer close(readerDone)
	defer close(keyCh)

	if f, ok := r.(*os.File); ok {
		fd := int(f.Fd())
		var buf [1]byte
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			default:
			}
			pfds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			n, err := unix.Poll(pfds, 50)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if n == 0 {
				continue
			}
			if pfds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
				return
			}
			if pfds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
				nr, rErr := unix.Read(fd, buf[:])
				if rErr != nil {
					if errors.Is(rErr, unix.EINTR) {
						continue
					}
					return
				}
				if nr <= 0 {
					return
				}
				select {
				case keyCh <- buf[0]:
				case <-done:
					return
				case <-ctx.Done():
					return
				}
			}
		}
	}

	buf := make([]byte, 1)
	for {
		n, err := r.Read(buf)
		if err != nil || n == 0 {
			return
		}
		select {
		case keyCh <- buf[0]:
		case <-done:
			return
		case <-ctx.Done():
			return
		}
	}
}

func makeRawStdin(r io.Reader) (func(), error) {
	f, ok := r.(*os.File)
	if !ok {
		return nil, nil
	}
	fd := int(f.Fd())
	orig, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	raw := *orig
	raw.Lflag &^= unix.ECHO | unix.ICANON
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return nil, err
	}
	return func() {
		// Terminal restore runs on exit when no recovery path exists.
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, orig)
	}, nil
}
