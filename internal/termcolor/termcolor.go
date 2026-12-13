// Package termcolor provides TTY-aware ANSI color helpers that respect NO_COLOR and TERM=dumb.
package termcolor

import (
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	reset       = "\x1b[0m"
	bold        = "\x1b[1m"
	dim         = "\x1b[2m"
	red         = "\x1b[31m"
	green       = "\x1b[32m"
	yellow      = "\x1b[33m"
	blue        = "\x1b[34m"
	magenta     = "\x1b[35m"
	cyan        = "\x1b[36m"
	boldRed     = "\x1b[1;31m"
	boldGreen   = "\x1b[1;32m"
	boldYellow  = "\x1b[1;33m"
	boldBlue    = "\x1b[1;34m"
	boldMagenta = "\x1b[1;35m"
	boldCyan    = "\x1b[1;36m"
)

// Palette wraps strings in ANSI escape codes when Enabled is true.
type Palette struct {
	Enabled bool
}

// New returns a Palette with color enabled when enabled is true.
func New(enabled bool) Palette {
	return Palette{Enabled: enabled}
}

// ForWriter returns a Palette enabled when w is an interactive terminal and NO_COLOR is unset.
func ForWriter(w io.Writer) Palette {
	return Palette{Enabled: ShouldColor(w, os.Getenv)}
}

// ShouldColor reports whether ANSI colors should be emitted to w.
func ShouldColor(w io.Writer, getenv func(string) string) bool {
	if w == nil {
		return false
	}
	if getenv != nil {
		if getenv("NO_COLOR") != "" {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(getenv("TERM")), "dumb") {
			return false
		}
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

func (p Palette) wrap(code, s string) string {
	if !p.Enabled || s == "" {
		return s
	}
	return code + s + reset
}

// Bold renders text in bold.
func (p Palette) Bold(s string) string { return p.wrap(bold, s) }

// Dim renders text in dim/faint style.
func (p Palette) Dim(s string) string { return p.wrap(dim, s) }

// Red renders text in red.
func (p Palette) Red(s string) string { return p.wrap(red, s) }

// Green renders text in green.
func (p Palette) Green(s string) string { return p.wrap(green, s) }

// Yellow renders text in yellow.
func (p Palette) Yellow(s string) string { return p.wrap(yellow, s) }

// Blue renders text in blue.
func (p Palette) Blue(s string) string { return p.wrap(blue, s) }

// Magenta renders text in magenta.
func (p Palette) Magenta(s string) string { return p.wrap(magenta, s) }

// Cyan renders text in cyan.
func (p Palette) Cyan(s string) string { return p.wrap(cyan, s) }

// BoldRed renders text in bold red.
func (p Palette) BoldRed(s string) string { return p.wrap(boldRed, s) }

// BoldGreen renders text in bold green.
func (p Palette) BoldGreen(s string) string { return p.wrap(boldGreen, s) }

// BoldYellow renders text in bold yellow.
func (p Palette) BoldYellow(s string) string { return p.wrap(boldYellow, s) }

// BoldBlue renders text in bold blue.
func (p Palette) BoldBlue(s string) string { return p.wrap(boldBlue, s) }

// BoldMagenta renders text in bold magenta.
func (p Palette) BoldMagenta(s string) string { return p.wrap(boldMagenta, s) }

// BoldCyan renders text in bold cyan.
func (p Palette) BoldCyan(s string) string { return p.wrap(boldCyan, s) }

// HTTPMethod colors an HTTP method by risk profile.
func (p Palette) HTTPMethod(method string) string {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return p.BoldGreen(method)
	case "POST", "PUT", "PATCH":
		return p.BoldYellow(method)
	case "DELETE":
		return p.BoldRed(method)
	case "CONNECT":
		return p.BoldCyan(method)
	default:
		return p.Bold(method)
	}
}

// HTTPStatus colors an HTTP status string by status class.
func (p Palette) HTTPStatus(status string) string {
	s := strings.TrimSpace(status)
	switch {
	case strings.HasPrefix(s, "2"):
		return p.BoldGreen(status)
	case strings.HasPrefix(s, "3"):
		return p.BoldCyan(status)
	case strings.HasPrefix(s, "4"):
		return p.BoldYellow(status)
	case strings.HasPrefix(s, "5"):
		return p.BoldRed(status)
	default:
		return p.Bold(status)
	}
}

// OnOff colors an enabled/on or disabled/off label.
func (p Palette) OnOff(enabled bool, onLabel, offLabel string) string {
	if enabled {
		return p.Green(onLabel)
	}
	return p.Dim(offLabel)
}
