package termcolor

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPaletteEnabledAndDisabled(t *testing.T) {
	plain := New(false)
	if got := plain.BoldRed("ERROR"); got != "ERROR" {
		t.Fatalf("plain.BoldRed = %q, want ERROR", got)
	}
	if got := plain.HTTPMethod("DELETE"); got != "DELETE" {
		t.Fatalf("plain.HTTPMethod = %q, want DELETE", got)
	}
	if got := plain.HTTPStatus("500 Internal Server Error"); got != "500 Internal Server Error" {
		t.Fatalf("plain.HTTPStatus = %q", got)
	}
	if got := plain.OnOff(true, "on", "off"); got != "on" {
		t.Fatalf("plain.OnOff(true) = %q", got)
	}

	colored := New(true)
	if got := colored.BoldRed("ERROR"); !strings.HasPrefix(got, "\x1b[1;31m") || !strings.HasSuffix(got, "\x1b[0m") {
		t.Fatalf("colored.BoldRed = %q", got)
	}
	if got := colored.Dim(""); got != "" {
		t.Fatalf("colored.Dim empty = %q, want empty", got)
	}
	if got := colored.HTTPMethod("GET"); !strings.Contains(got, "\x1b[1;32mGET\x1b[0m") {
		t.Fatalf("colored.HTTPMethod(GET) = %q", got)
	}
	if got := colored.HTTPMethod("POST"); !strings.Contains(got, "\x1b[1;33mPOST\x1b[0m") {
		t.Fatalf("colored.HTTPMethod(POST) = %q", got)
	}
	if got := colored.HTTPMethod("DELETE"); !strings.Contains(got, "\x1b[1;31mDELETE\x1b[0m") {
		t.Fatalf("colored.HTTPMethod(DELETE) = %q", got)
	}
	if got := colored.HTTPStatus("200 OK"); !strings.Contains(got, "\x1b[1;32m200 OK\x1b[0m") {
		t.Fatalf("colored.HTTPStatus(200) = %q", got)
	}
	if got := colored.HTTPStatus("404 Not Found"); !strings.Contains(got, "\x1b[1;33m404 Not Found\x1b[0m") {
		t.Fatalf("colored.HTTPStatus(404) = %q", got)
	}
	if got := colored.OnOff(false, "on", "off"); !strings.Contains(got, "\x1b[2moff\x1b[0m") {
		t.Fatalf("colored.OnOff(false) = %q", got)
	}
}

func TestShouldColorNonTTYAndNoColor(t *testing.T) {
	var buf bytes.Buffer
	if ShouldColor(&buf, func(string) string { return "" }) {
		t.Fatal("expected non-file writer to disable color")
	}
	if ShouldColor(nil, func(string) string { return "" }) {
		t.Fatal("expected nil writer to disable color")
	}
	if ShouldColor(&buf, func(k string) string {
		if k == "NO_COLOR" {
			return "1"
		}
		return ""
	}) {
		t.Fatal("expected NO_COLOR=1 to disable color")
	}
	if ShouldColor(&buf, func(k string) string {
		if k == "TERM" {
			return "dumb"
		}
		return ""
	}) {
		t.Fatal("expected TERM=dumb to disable color")
	}
}

func TestPaletteAllMethodsTable(t *testing.T) {
	colored := New(true)
	plain := New(false)

	styleCases := []struct {
		name string
		fn   func(Palette, string) string
		code string
	}{
		{"Bold", Palette.Bold, "\x1b[1m"},
		{"Dim", Palette.Dim, "\x1b[2m"},
		{"Red", Palette.Red, "\x1b[31m"},
		{"Green", Palette.Green, "\x1b[32m"},
		{"Yellow", Palette.Yellow, "\x1b[33m"},
		{"Blue", Palette.Blue, "\x1b[34m"},
		{"Magenta", Palette.Magenta, "\x1b[35m"},
		{"Cyan", Palette.Cyan, "\x1b[36m"},
		{"BoldRed", Palette.BoldRed, "\x1b[1;31m"},
		{"BoldGreen", Palette.BoldGreen, "\x1b[1;32m"},
		{"BoldYellow", Palette.BoldYellow, "\x1b[1;33m"},
		{"BoldBlue", Palette.BoldBlue, "\x1b[1;34m"},
		{"BoldMagenta", Palette.BoldMagenta, "\x1b[1;35m"},
		{"BoldCyan", Palette.BoldCyan, "\x1b[1;36m"},
	}
	for _, tc := range styleCases {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.code + "hello" + "\x1b[0m"
			if got := tc.fn(colored, "hello"); got != want {
				t.Errorf("colored.%s = %q, want %q", tc.name, got, want)
			}
			if got := tc.fn(colored, ""); got != "" {
				t.Errorf("colored.%s(\"\") = %q, want empty", tc.name, got)
			}
			if got := tc.fn(plain, "hello"); got != "hello" {
				t.Errorf("plain.%s = %q, want \"hello\"", tc.name, got)
			}
		})
	}

	methodCases := []struct {
		method string
		code   string
	}{
		{"GET", "\x1b[1;32m"},
		{"HEAD", "\x1b[1;32m"},
		{"OPTIONS", "\x1b[1;32m"},
		{"POST", "\x1b[1;33m"},
		{"PUT", "\x1b[1;33m"},
		{"PATCH", "\x1b[1;33m"},
		{"DELETE", "\x1b[1;31m"},
		{"CONNECT", "\x1b[1;36m"},
		{"TRACE", "\x1b[1m"},
		{"  get  ", "\x1b[1;32m"},
	}
	for _, tc := range methodCases {
		want := tc.code + tc.method + "\x1b[0m"
		if got := colored.HTTPMethod(tc.method); got != want {
			t.Errorf("colored.HTTPMethod(%q) = %q, want %q", tc.method, got, want)
		}
		if got := plain.HTTPMethod(tc.method); got != tc.method {
			t.Errorf("plain.HTTPMethod(%q) = %q, want %q", tc.method, got, tc.method)
		}
	}

	statusCases := []struct {
		status string
		code   string
	}{
		{"200 OK", "\x1b[1;32m"},
		{"301 Moved Permanently", "\x1b[1;36m"},
		{"404 Not Found", "\x1b[1;33m"},
		{"503 Service Unavailable", "\x1b[1;31m"},
		{"100 Continue", "\x1b[1m"},
		{"unknown", "\x1b[1m"},
	}
	for _, tc := range statusCases {
		want := tc.code + tc.status + "\x1b[0m"
		if got := colored.HTTPStatus(tc.status); got != want {
			t.Errorf("colored.HTTPStatus(%q) = %q, want %q", tc.status, got, want)
		}
		if got := plain.HTTPStatus(tc.status); got != tc.status {
			t.Errorf("plain.HTTPStatus(%q) = %q, want %q", tc.status, got, tc.status)
		}
	}

	onOffCases := []struct {
		enabled bool
		wantCol string
		wantPln string
	}{
		{true, "\x1b[32mON\x1b[0m", "ON"},
		{false, "\x1b[2mOFF\x1b[0m", "OFF"},
	}
	for _, tc := range onOffCases {
		if got := colored.OnOff(tc.enabled, "ON", "OFF"); got != tc.wantCol {
			t.Errorf("colored.OnOff(%v) = %q, want %q", tc.enabled, got, tc.wantCol)
		}
		if got := plain.OnOff(tc.enabled, "ON", "OFF"); got != tc.wantPln {
			t.Errorf("plain.OnOff(%v) = %q, want %q", tc.enabled, got, tc.wantPln)
		}
	}
}

func TestForWriterNonTTY(t *testing.T) {
	if p := ForWriter(nil); p.Enabled {
		t.Error("ForWriter(nil) enabled color, want false")
	}
	var buf bytes.Buffer
	if p := ForWriter(&buf); p.Enabled {
		t.Error("ForWriter(&buf) enabled color, want false")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			t.Errorf("close temp file: %v", cErr)
		}
	}()
	if p := ForWriter(f); p.Enabled {
		t.Error("ForWriter(regular file) enabled color, want false")
	}
}
