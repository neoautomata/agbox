package termcolor

import (
	"bytes"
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
