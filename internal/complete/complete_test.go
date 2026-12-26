package complete

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testProviders() Providers {
	return Providers{
		Categories: func() []string {
			return []string{"core", "go", "rust", "esphome", "embedded-rust", "chrome", "hugo", "caddy"}
		},
		Profiles: func() []string {
			return []string{"dev", "docs", "prod"}
		},
		Skills: func() []string {
			return []string{"code-review", "commit-msg"}
		},
		Rules: func() []string {
			return []string{"AGBOX_ENV_RULES", "team-style"}
		},
		Sandboxes: func(filter SandboxFilter) []string {
			switch filter {
			case SandboxRunning:
				return []string{"agbox-app", "agbox-run-101"}
			case SandboxSuspended:
				return []string{"agbox-paused"}
			default:
				return []string{"agbox-app", "agbox-paused", "agbox-run-101"}
			}
		},
		Shares: func(sandbox string) []string {
			if sandbox == "agbox-app" {
				return []string{"backend", "frontend"}
			}
			return nil
		},
		Services: func() []string {
			return []string{"web", "work"}
		},
	}
}

func TestCompleteTable(t *testing.T) {
	p := testProviders()

	tests := []struct {
		name      string
		args      []string
		wantCands []string
		wantDir   Directive
	}{
		{
			name:      "empty args lists all modes",
			args:      nil,
			wantCands: allModes,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "top-level mode prefix",
			args:      []string{"co"},
			wantCands: []string{"completion"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "top-level global flag",
			args:      []string{"--a"},
			wantCands: []string{"--allow-root"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "leading allow-root then mode prefix",
			args:      []string{"--allow-root", "st"},
			wantCands: []string{"stop", "status"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "completion shell",
			args:      []string{"completion", ""},
			wantCands: []string{"bash"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "completion flag",
			args:      []string{"completion", "--"},
			wantCands: []string{"--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remove flags",
			args:      []string{"remove", "-"},
			wantCands: []string{"-y", "--yes", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "create-base agent",
			args:      []string{"create-base", "--force", ""},
			wantCands: []string{"opencode", "antigravity", "both"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "create-base comma categories",
			args:      []string{"create-base", "--add", "core,g"},
			wantCands: []string{"core,go"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "create-base equals categories",
			args:      []string{"create-base", "--add=core,r"},
			wantCands: []string{"--add=core,rust"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "create-base deduplicates used categories",
			args:      []string{"create-base", "--add", "go,g"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "edit-base positional categories",
			args:      []string{"edit-base", "e"},
			wantCands: []string{"esphome", "embedded-rust"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "update clear target",
			args:      []string{"update", "clear", ""},
			wantCands: []string{"antigravity", "opencode", "all"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "auth logout target",
			args:      []string{"auth", "logout", "o"},
			wantCands: []string{"opencode"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "skills add uses file directive",
			args:      []string{"skills", "add", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "skills rm lists installed skills",
			args:      []string{"skills", "rm", "co"},
			wantCands: []string{"code-review", "commit-msg"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules show lists installed rules",
			args:      []string{"rules", "show", "t"},
			wantCands: []string{"team-style"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules rm with --all suppresses names",
			args:      []string{"rules", "rm", "--all", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile create --size values",
			args:      []string{"profile", "create", "--size", "1"},
			wantCands: []string{"10G"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile rm lists profiles",
			args:      []string{"profile", "rm", "d"},
			wantCands: []string{"dev", "docs"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share set lists sandboxes",
			args:      []string{"share", "set", "--ro", "agbox-"},
			wantCands: []string{"agbox-app", "agbox-paused", "agbox-run-101"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share set lists shares for sandbox",
			args:      []string{"share", "set", "--ro", "agbox-app", ""},
			wantCands: []string{"backend", "frontend"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share add path modifiers exclude conflicting ro and vcs-hooks",
			args:      []string{"share", "add", "agbox-app", "./proj:ro,"},
			wantCands: []string{"./proj:ro,mask", "./proj:ro,vcs", "./proj:ro,secrets", "./proj:ro,mask-secrets", "./proj:ro,as="},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share add as= modifier uses nospace",
			args:      []string{"share", "add", "agbox-app", "./proj:a"},
			wantCands: []string{"./proj:as="},
			wantDir:   DirectiveNoSpace,
		},
		{
			name:      "run --profile lists profiles",
			args:      []string{"run", "--profile", "p"},
			wantCands: []string{"prod"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run bare-bash split equals for --profile",
			args:      []string{"run", "--profile", "=", "d"},
			wantCands: []string{"dev", "docs"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run bare-bash split colon for share opts",
			args:      []string{"run", "./proj", ":", "rw,v"},
			wantCands: []string{"rw,vcs", "rw,vcs-hooks"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --net lists profiles",
			args:      []string{"run", "--net", "p"},
			wantCands: []string{"public", "private", "proxy"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run first positional offers agents and files",
			args:      []string{"run", "--ro", ""},
			wantCands: []string{"opencode", "antigravity"},
			wantDir:   DirectiveFile,
		},
		{
			name:      "run disallows flags after path",
			args:      []string{"run", "./proj", "--r"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "run disallows flags after double dash",
			args:      []string{"run", "--", "-"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "suspend lists running sandboxes",
			args:      []string{"suspend", ""},
			wantCands: []string{"agbox-app", "agbox-run-101"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "resume lists suspended sandboxes",
			args:      []string{"resume", "-c", ""},
			wantCands: []string{"agbox-paused"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "stop lists all sandboxes",
			args:      []string{"stop", ""},
			wantCands: []string{"agbox-app", "agbox-paused", "agbox-run-101"},
			wantDir:   DirectiveNoFiles,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Complete(tc.args, p)
			if got.Directive != tc.wantDir {
				t.Errorf("Complete(%q).Directive = %q, want %q", tc.args, got.Directive, tc.wantDir)
			}
			if !slices.Equal(got.Candidates, tc.wantCands) {
				t.Errorf("Complete(%q).Candidates = %v, want %v", tc.args, got.Candidates, tc.wantCands)
			}
		})
	}
}

func TestFormatResult(t *testing.T) {
	out := FormatResult(Result{
		Candidates: []string{"alpha", "", "bad\nline", "beta"},
		Directive:  DirectiveNoSpace,
	})
	want := "alpha\nbeta\n:nospace\n"
	if out != want {
		t.Fatalf("FormatResult = %q, want %q", out, want)
	}
}

func TestBashScriptSyntaxAndShellcheck(t *testing.T) {
	script := BashScript()
	if !strings.Contains(script, "complete -F _agbox_completions agbox") {
		t.Fatal("BashScript missing complete registration")
	}

	t.Run("bash -n", func(t *testing.T) {
		bashPath, err := exec.LookPath("bash")
		if err != nil {
			t.Skip("bash not installed")
		}
		cmd := exec.Command(bashPath, "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("bash -n failed: %v\n%s", err, string(out))
		}
	})

	t.Run("shellcheck", func(t *testing.T) {
		scPath, err := exec.LookPath("shellcheck")
		if err != nil {
			t.Skip("shellcheck not installed")
		}
		cmd := exec.Command(scPath, "-s", "bash", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("shellcheck failed: %v\n%s", err, string(out))
		}
	})
}

func TestCompleteService(t *testing.T) {
	p := testProviders()

	tests := []struct {
		name      string
		args      []string
		wantCands []string
		wantDir   Directive
	}{
		{
			name:      "service actions",
			args:      []string{"service", ""},
			wantCands: []string{"list", "show", "set", "add", "enable", "disable", "start", "stop", "restart", "logs", "rm", "linger"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service leading flags",
			args:      []string{"service", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service list flags",
			args:      []string{"service", "list", "--"},
			wantCands: []string{"--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service list no positionals",
			args:      []string{"service", "list", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add pre-name flags exclude run flags",
			args:      []string{"service", "add", "--"},
			wantCands: []string{"--force", "--env-file", "--enable", "--now", "--no-linger", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add pre-name env-file space",
			args:      []string{"service", "add", "--env-file", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "service add pre-name env-file equals",
			args:      []string{"service", "add", "--env-file=sec"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "service add pre-name free-form name",
			args:      []string{"service", "add", "--force", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name flags include run flags",
			args:      []string{"service", "add", "web", "--ser"},
			wantCands: []string{"--serve"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name env-file space",
			args:      []string{"service", "add", "web", "--env-file", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "service add post-name env-file equals",
			args:      []string{"service", "add", "web", "--env-file=foo"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "service add post-name profile value",
			args:      []string{"service", "add", "web", "--profile", "d"},
			wantCands: []string{"dev", "docs"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name profile equals",
			args:      []string{"service", "add", "web", "--profile=p"},
			wantCands: []string{"--profile=prod"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name net value",
			args:      []string{"service", "add", "web", "--net", "p"},
			wantCands: []string{"public", "private", "proxy"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name cpus value",
			args:      []string{"service", "add", "web", "--cpus", "4"},
			wantCands: []string{"4"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name memory value",
			args:      []string{"service", "add", "web", "--memory", "1"},
			wantCands: []string{"16G"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name share modifiers",
			args:      []string{"service", "add", "web", "--share", "./app:rw,v"},
			wantCands: []string{"./app:rw,vcs", "./app:rw,vcs-hooks"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name port value",
			args:      []string{"service", "add", "web", "--port", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name cmd value",
			args:      []string{"service", "add", "web", "--cmd", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add post-name net-rule value",
			args:      []string{"service", "add", "web", "--net-rule", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service create offers agents and files after name",
			args:      []string{"service", "create", "--env-file", "/etc/a.env", "web", "--serve", "--port", "4096", ""},
			wantCands: []string{"opencode", "antigravity"},
			wantDir:   DirectiveFile,
		},
		{
			name:      "service add after agent offers files only",
			args:      []string{"service", "add", "web", "opencode", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "service add positional share modifiers",
			args:      []string{"service", "add", "web", "opencode", "./repo:ro,"},
			wantCands: []string{"./repo:ro,mask", "./repo:ro,vcs", "./repo:ro,secrets", "./repo:ro,mask-secrets", "./repo:ro,as="},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add after path disallows flags",
			args:      []string{"service", "add", "web", "./repo", "--s"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "service add after double dash offers files",
			args:      []string{"service", "add", "web", "--", "-"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "service enable flags",
			args:      []string{"service", "enable", "--n"},
			wantCands: []string{"--now", "--no-linger"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service enable names",
			args:      []string{"service", "enable", "w"},
			wantCands: []string{"web", "work"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service enable extra positional empty",
			args:      []string{"service", "enable", "web", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service disable flags",
			args:      []string{"service", "disable", "--"},
			wantCands: []string{"--now", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service disable names",
			args:      []string{"service", "disable", "we"},
			wantCands: []string{"web"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service start flags and names",
			args:      []string{"service", "start", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service stop names",
			args:      []string{"service", "stop", "wo"},
			wantCands: []string{"work"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service restart extra positional",
			args:      []string{"service", "restart", "web", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service logs flags",
			args:      []string{"service", "logs", "-"},
			wantCands: []string{"-f", "--follow", "-n", "--lines", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service logs lines value",
			args:      []string{"service", "logs", "-n", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service logs lines equals",
			args:      []string{"service", "logs", "--lines=50"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service logs name after -n",
			args:      []string{"service", "logs", "-n", "20", "w"},
			wantCands: []string{"web", "work"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service rm flags",
			args:      []string{"service", "rm", "--"},
			wantCands: []string{"--force", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service rm names",
			args:      []string{"service", "rm", "--force", "w"},
			wantCands: []string{"web", "work"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service linger subcommands",
			args:      []string{"service", "linger", ""},
			wantCands: []string{"status", "enable"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service linger flags",
			args:      []string{"service", "linger", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service linger extra positional",
			args:      []string{"service", "linger", "status", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service unknown action",
			args:      []string{"service", "unknown", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Complete(tc.args, p)
			if got.Directive != tc.wantDir {
				t.Errorf("Complete(%q).Directive = %q, want %q", tc.args, got.Directive, tc.wantDir)
			}
			if !slices.Equal(got.Candidates, tc.wantCands) {
				t.Errorf("Complete(%q).Candidates = %v, want %v", tc.args, got.Candidates, tc.wantCands)
			}
		})
	}
}

func TestCompleteModeCoverageAndSymmetricShareConflict(t *testing.T) {
	p := testProviders()

	tests := []struct {
		name      string
		args      []string
		wantCands []string
		wantDir   Directive
	}{
		// Symmetric vcs-hooks/ro conflict in completeShareSpec.
		{
			name:      "share vcs-hooks excludes ro symmetrically",
			args:      []string{"share", "add", "agbox-app", "./proj:vcs-hooks,"},
			wantCands: []string{"./proj:vcs-hooks,rw", "./proj:vcs-hooks,secrets", "./proj:vcs-hooks,mask-secrets", "./proj:vcs-hooks,as="},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share as= deduplicates as= modifier",
			args:      []string{"share", "add", "agbox-app", "./proj:as=app,"},
			wantCands: []string{"./proj:as=app,ro", "./proj:as=app,rw", "./proj:as=app,mask", "./proj:as=app,vcs", "./proj:as=app,vcs-hooks", "./proj:as=app,secrets", "./proj:as=app,mask-secrets"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share add path without colon uses file directive",
			args:      []string{"share", "add", "agbox-app", "./proj"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "run --share= without colon uses file directive",
			args:      []string{"run", "--share=./proj"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "run path with colon in parent dir uses file directive",
			args:      []string{"run", "/tmp/dir:1/ag"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "run share spec with second colon does not repeat modifiers",
			args:      []string{"run", "./proj:rw:"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run empty path before colon returns no modifiers",
			args:      []string{"run", ":"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --ro excludes ro, rw, and vcs-hooks from share modifiers",
			args:      []string{"run", "--ro", "./proj:"},
			wantCands: []string{"./proj:mask", "./proj:vcs", "./proj:secrets", "./proj:mask-secrets", "./proj:as="},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --rw excludes ro and rw from share modifiers",
			args:      []string{"run", "--rw", "./proj:"},
			wantCands: []string{"./proj:mask", "./proj:vcs", "./proj:vcs-hooks", "./proj:secrets", "./proj:mask-secrets", "./proj:as="},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --vcs excludes vcs modifiers from share modifiers",
			args:      []string{"run", "--vcs", "./proj:"},
			wantCands: []string{"./proj:ro", "./proj:rw", "./proj:secrets", "./proj:mask-secrets", "./proj:as="},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run mask-vcs alias excludes vcs modifiers",
			args:      []string{"run", "./proj:mask-vcs,"},
			wantCands: []string{"./proj:mask-vcs,ro", "./proj:mask-vcs,rw", "./proj:mask-vcs,secrets", "./proj:mask-vcs,mask-secrets", "./proj:mask-vcs,as="},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --no-sh completes --no-share-hub",
			args:      []string{"run", "--no-sh"},
			wantCands: []string{"--no-share-hub"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add --no-sh completes --no-share-hub",
			args:      []string{"service", "add", "web", "--no-sh"},
			wantCands: []string{"--no-share-hub"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service show completes service names",
			args:      []string{"service", "show", ""},
			wantCands: []string{"web", "work"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service set completes service names and flags",
			args:      []string{"service", "set", "web", "--add-"},
			wantCands: []string{"--add-share"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service set --cpus suggests default and counts",
			args:      []string{"service", "set", "web", "--cpus", "d"},
			wantCands: []string{"default"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "prune flags",
			args:      []string{"prune", "--d"},
			wantCands: []string{"--dry-run"},
			wantDir:   DirectiveNoFiles,
		},
		// Top-level edge cases and simple modes.
		{
			name:      "leading unknown flag returns empty",
			args:      []string{"--bogus", "run"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "setup flags",
			args:      []string{"setup", ""},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "status non-flag returns empty",
			args:      []string{"status", "foo"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "version empty positional returns empty",
			args:      []string{"version", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "version flags",
			args:      []string{"version", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "version --allow-root prefix",
			args:      []string{"version", "--a"},
			wantCands: []string{"--allow-root"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "help returns empty",
			args:      []string{"help", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "unknown mode returns empty",
			args:      []string{"nonexistent", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "completion extra positional",
			args:      []string{"completion", "bash", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		// create-base & edit-base.
		{
			name:      "create-base flags",
			args:      []string{"create-base", "--f"},
			wantCands: []string{"--force"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "create-base extra positional",
			args:      []string{"create-base", "both", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "edit-base --add value",
			args:      []string{"edit-base", "--add", "h"},
			wantCands: []string{"hugo"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "edit-base --cmd value",
			args:      []string{"edit-base", "--cmd", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "edit-base --categories= value",
			args:      []string{"edit-base", "--categories=c"},
			wantCands: []string{"--categories=core", "--categories=chrome", "--categories=caddy"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "edit-base --cmd= value",
			args:      []string{"edit-base", "--cmd=ls"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "edit-base flags",
			args:      []string{"edit-base", "--no-"},
			wantCands: []string{"--no-snap"},
			wantDir:   DirectiveNoFiles,
		},
		// update.
		{
			name:      "update flags",
			args:      []string{"update", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "update first positional",
			args:      []string{"update", ""},
			wantCands: []string{"antigravity", "opencode", "both", "status", "clear"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "update extra positional",
			args:      []string{"update", "clear", "all", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		// auth.
		{
			name:      "auth flags",
			args:      []string{"auth", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "auth first positional",
			args:      []string{"auth", ""},
			wantCands: []string{"antigravity", "opencode", "status", "logout"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "auth login target",
			args:      []string{"auth", "login", ""},
			wantCands: []string{"antigravity", "opencode"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "auth extra positional",
			args:      []string{"auth", "logout", "all", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		// skills.
		{
			name:      "skills actions",
			args:      []string{"skills", ""},
			wantCands: []string{"list", "add", "rm"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "skills top flags",
			args:      []string{"skills", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "skills list flags",
			args:      []string{"skills", "list", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "skills list pos",
			args:      []string{"skills", "list", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "skills add flags",
			args:      []string{"skills", "add", "-"},
			wantCands: []string{"--force", "-f", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "skills add extra pos",
			args:      []string{"skills", "add", "./my-skill", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "skills rm flags",
			args:      []string{"skills", "rm", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "skills rm extra pos",
			args:      []string{"skills", "rm", "code-review", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "skills unknown action",
			args:      []string{"skills", "unknown", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		// rules.
		{
			name:      "rules actions",
			args:      []string{"rules", ""},
			wantCands: []string{"list", "add", "show", "rm"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules top flags",
			args:      []string{"rules", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules --name value",
			args:      []string{"rules", "add", "--name", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules --name= value",
			args:      []string{"rules", "add", "--name=foo"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules list flags",
			args:      []string{"rules", "list", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules list pos",
			args:      []string{"rules", "list", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules add flags",
			args:      []string{"rules", "add", "-"},
			wantCands: []string{"--force", "-f", "--name", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules add file",
			args:      []string{"rules", "add", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "rules add extra pos",
			args:      []string{"rules", "add", "style.md", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules show flags",
			args:      []string{"rules", "show", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules show extra pos",
			args:      []string{"rules", "show", "team-style", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules rm flags",
			args:      []string{"rules", "rm", "-"},
			wantCands: []string{"--all", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules rm names",
			args:      []string{"rules", "rm", "AG"},
			wantCands: []string{"AGBOX_ENV_RULES"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules rm extra pos",
			args:      []string{"rules", "rm", "team-style", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "rules unknown action",
			args:      []string{"rules", "unknown", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		// profile.
		{
			name:      "profile actions",
			args:      []string{"profile", ""},
			wantCands: []string{"list", "create", "rm"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile top flags",
			args:      []string{"profile", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile --size= value",
			args:      []string{"profile", "create", "--size=2"},
			wantCands: []string{"--size=20G"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile list flags",
			args:      []string{"profile", "list", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile list pos",
			args:      []string{"profile", "list", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile create flags",
			args:      []string{"profile", "create", "-"},
			wantCands: []string{"--size", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile create pos",
			args:      []string{"profile", "create", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile rm flags",
			args:      []string{"profile", "rm", "-"},
			wantCands: []string{"--force", "-f", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile rm extra pos",
			args:      []string{"profile", "rm", "dev", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "profile unknown action",
			args:      []string{"profile", "unknown", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		// share.
		{
			name:      "share actions",
			args:      []string{"share", ""},
			wantCands: []string{"list", "add", "set", "rm"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share top flags",
			args:      []string{"share", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share --as value",
			args:      []string{"share", "add", "--as", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share --as= value",
			args:      []string{"share", "add", "--as=alias"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share list flags",
			args:      []string{"share", "list", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share list sandboxes",
			args:      []string{"share", "list", "agbox-a"},
			wantCands: []string{"agbox-app"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share list extra pos",
			args:      []string{"share", "list", "agbox-app", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share add flags",
			args:      []string{"share", "add", "--v"},
			wantCands: []string{"--vcs", "--vcs-hooks"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share add sandboxes",
			args:      []string{"share", "add", "agbox-a"},
			wantCands: []string{"agbox-app"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share add extra pos",
			args:      []string{"share", "add", "agbox-app", "./p", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share set flags",
			args:      []string{"share", "set", "--f"},
			wantCands: []string{"--force"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share set extra pos",
			args:      []string{"share", "set", "agbox-app", "backend", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share rm flags",
			args:      []string{"share", "rm", "-"},
			wantCands: []string{"--force", "-f", "--transient", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share unknown action flag",
			args:      []string{"share", "unknown", "-"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share unknown action pos",
			args:      []string{"share", "unknown", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		// run flag values and resume.
		{
			name:      "run flags",
			args:      []string{"run", "--share-"},
			wantCands: []string{"--share-hub"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --cpus values",
			args:      []string{"run", "--cpus", ""},
			wantCands: cpuSuggestions,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --memory values",
			args:      []string{"run", "--memory", "4"},
			wantCands: []string{"4G"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --share value",
			args:      []string{"run", "--share", "./dir:rw,m"},
			wantCands: []string{"./dir:rw,mask", "./dir:rw,mask-secrets"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --port value",
			args:      []string{"run", "--port", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "resume flags",
			args:      []string{"resume", "--no-"},
			wantCands: []string{"--no-auth", "--no-skills", "--no-rules", "--no-agent-cache"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "resume -s value",
			args:      []string{"resume", "-s", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "resume --session= value",
			args:      []string{"resume", "--session=abc"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "resume extra pos",
			args:      []string{"resume", "agbox-paused", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "suspend flags",
			args:      []string{"suspend", "-"},
			wantCands: basicFlags,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "stop extra pos",
			args:      []string{"stop", "agbox-app", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Complete(tc.args, p)
			if got.Directive != tc.wantDir {
				t.Errorf("Complete(%q).Directive = %q, want %q", tc.args, got.Directive, tc.wantDir)
			}
			if !slices.Equal(got.Candidates, tc.wantCands) {
				t.Errorf("Complete(%q).Candidates = %v, want %v", tc.args, got.Candidates, tc.wantCands)
			}
		})
	}

	// Nil providers and default FormatResult directive behave safely.
	if got := Complete([]string{"share", "set", "agbox-app", ""}, Providers{}); len(got.Candidates) != 0 {
		t.Errorf("expected empty candidates with nil Providers, got %v", got.Candidates)
	}
	if got := Complete([]string{"stop", ""}, Providers{}); len(got.Candidates) != 0 {
		t.Errorf("expected empty sandbox candidates with nil Providers, got %v", got.Candidates)
	}
	if got := Complete([]string{"service", "start", ""}, Providers{}); len(got.Candidates) != 0 {
		t.Errorf("expected empty service candidates with nil Providers, got %v", got.Candidates)
	}
	if out := FormatResult(Result{Candidates: []string{"x"}}); out != "x\n:nofiles\n" {
		t.Errorf("FormatResult default directive = %q, want x\\n:nofiles\\n", out)
	}
}

func TestBashLtrimWordbreakRightmostSeparator(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}

	// Load BashScript in a subshell and verify _agbox_ltrim_wordbreak_completions trims up to the rightmost of ':' or '='.
	testDriver := BashScript() + `
COMP_WORDBREAKS=" :=	"

COMPREPLY=("./proj:as=app" "./proj:as=api")
_agbox_ltrim_wordbreak_completions "./proj:as=a"
printf 'case1=%s|%s\n' "${COMPREPLY[0]}" "${COMPREPLY[1]}"

COMPREPLY=("--share=./proj:rw,mask" "--share=./proj:rw,vcs")
_agbox_ltrim_wordbreak_completions "--share=./proj:rw"
printf 'case2=%s|%s\n' "${COMPREPLY[0]}" "${COMPREPLY[1]}"

COMPREPLY=("--share=./proj:as=web" "--share=./proj:as=work")
_agbox_ltrim_wordbreak_completions "--share=./proj:as=w"
printf 'case3=%s|%s\n' "${COMPREPLY[0]}" "${COMPREPLY[1]}"

COMPREPLY=("--profile=dev" "--profile=docs")
_agbox_ltrim_wordbreak_completions "--profile=d"
printf 'case4=%s|%s\n' "${COMPREPLY[0]}" "${COMPREPLY[1]}"
`
	cmd := exec.Command(bashPath, "-e")
	cmd.Stdin = strings.NewReader(testDriver)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash runtime test failed: %v\n%s", err, string(out))
	}
	got := string(out)
	for _, want := range []string{
		"case1=app|api\n",
		"case2=rw,mask|rw,vcs\n",
		"case3=web|work\n",
		"case4=dev|docs\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("bash wordbreak trim output missing %q:\n%s", want, got)
		}
	}
}

func TestBashCompletionsRuntimeDirectives(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}

	tmpDir := t.TempDir()
	envFile := filepath.Join(tmpDir, "service-secret.env")
	policyFile := filepath.Join(tmpDir, "policy-prod.json")
	cwdDir := filepath.Join(tmpDir, "work-dir")
	cwdFile := filepath.Join(tmpDir, "work-file.txt")
	if err := os.WriteFile(envFile, []byte("K=V\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyFile, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cwdDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cwdFile, []byte("not-a-dir\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build a fake agbox binary that emits completion directives for each test case.
	fakeAgbox := filepath.Join(tmpDir, "fake-agbox")
	fakeScript := `#!/usr/bin/env bash
case "${3:-}" in
  skills) printf ':file\n' ;;
  dirmode) printf ':dir\n' ;;
  nospacemode) printf './proj:as=\n:nospace\n' ;;
  *)
    last="${@: -1}"
    case "${last}" in
      --env-file=*|--policy=*) printf ':file\n' ;;
      --allow-cwd=*) printf ':dir\n' ;;
      *) printf ':nofiles\n' ;;
    esac
    ;;
esac
`
	if err := os.WriteFile(fakeAgbox, []byte(fakeScript), 0o700); err != nil {
		t.Fatal(err)
	}

	testDriver := BashScript() + fmt.Sprintf(`
FAKE_AGBOX=%q
TMPDIR_FIX=%q

# Case 1: plain file directive matches files in tmpDir.
COMP_WORDBREAKS=" :=	"
COMP_WORDS=("${FAKE_AGBOX}" "skills" "add" "${TMPDIR_FIX}/service-sec")
COMP_CWORD=3
_agbox_completions
printf 'plain_file=%%s\n' "${COMPREPLY[*]}"

# Case 2: plain dir directive matches directories only, excluding work-file.txt.
COMP_WORDS=("${FAKE_AGBOX}" "dirmode" "${TMPDIR_FIX}/work-")
COMP_CWORD=2
_agbox_completions
printf 'plain_dir=%%s\n' "${COMPREPLY[*]}"

# Case 3: nospace directive returns candidate cleanly.
COMP_WORDS=("${FAKE_AGBOX}" "nospacemode" "./proj:a")
COMP_CWORD=2
_agbox_completions
printf 'nospace=%%s\n' "${COMPREPLY[*]}"

# Case 4: --env-file=<path> with '=' in COMP_WORDBREAKS trims '--env-file=' after matching.
COMP_WORDBREAKS=" :=	"
COMP_WORDS=("${FAKE_AGBOX}" "service" "add" "--env-file=${TMPDIR_FIX}/service-sec")
COMP_CWORD=3
_agbox_completions
printf 'env_trimmed=%%s\n' "${COMPREPLY[*]}"

# Case 5: --policy=<path> without '=' in COMP_WORDBREAKS preserves '--policy=' prefix.
COMP_WORDBREAKS=" 	"
COMP_WORDS=("${FAKE_AGBOX}" "remote" "connect" "--policy=${TMPDIR_FIX}/policy-p")
COMP_CWORD=3
_agbox_completions
printf 'policy_prefixed=%%s\n' "${COMPREPLY[*]}"

# Case 6: --allow-cwd=<path> completes only directories and preserves prefix when '=' is not a wordbreak.
COMP_WORDBREAKS=" 	"
COMP_WORDS=("${FAKE_AGBOX}" "remote" "serve" "--allow-cwd=${TMPDIR_FIX}/work-")
COMP_CWORD=3
_agbox_completions
printf 'cwd_prefixed=%%s\n' "${COMPREPLY[*]}"

# Case 7: --allow-cwd=<path> with '=' in COMP_WORDBREAKS trims '--allow-cwd=' and matches only the directory.
COMP_WORDBREAKS=" :=	"
COMP_WORDS=("${FAKE_AGBOX}" "remote" "serve" "--allow-cwd=${TMPDIR_FIX}/work-")
COMP_CWORD=3
_agbox_completions
printf 'cwd_trimmed=%%s\n' "${COMPREPLY[*]}"
`, fakeAgbox, tmpDir)

	cmd := exec.Command(bashPath, "-e")
	cmd.Stdin = strings.NewReader(testDriver)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash runtime completion test failed: %v\n%s", err, string(out))
	}
	got := string(out)
	for _, want := range []string{
		"plain_file=" + envFile + "\n",
		"plain_dir=" + cwdDir + "\n",
		"nospace=as=\n",
		"env_trimmed=" + envFile + "\n",
		"policy_prefixed=--policy=" + policyFile + "\n",
		"cwd_prefixed=--allow-cwd=" + cwdDir + "\n",
		"cwd_trimmed=" + cwdDir + "\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("bash completion output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, cwdFile) {
		t.Errorf("dir completion unexpectedly matched regular file %q:\n%s", cwdFile, got)
	}
}

func TestCompleteRemoteSubcommands(t *testing.T) {
	p := Providers{
		Sandboxes: func(filter SandboxFilter) []string {
			if filter == SandboxRunning {
				return []string{"agbox-dev", "agbox-prod"}
			}
			return []string{"agbox-dev", "agbox-prod", "agbox-old"}
		},
	}

	cases := []struct {
		name      string
		args      []string
		wantCands []string
		wantDir   Directive
	}{
		{
			name:      "top-level mode includes remote",
			args:      []string{"rem"},
			wantCands: []string{"remote", "remove"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote actions",
			args:      []string{"remote", ""},
			wantCands: []string{"serve", "connect", "policy"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote serve flags",
			args:      []string{"remote", "serve", "--allow-"},
			wantCands: []string{"--allow-from", "--allow-cwd", "--allow-new-privs", "--allow-root"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote serve --allow-cwd space uses dir directive",
			args:      []string{"remote", "serve", "--allow-cwd", ""},
			wantCands: nil,
			wantDir:   DirectiveDir,
		},
		{
			name:      "remote serve --allow-cwd= uses dir directive",
			args:      []string{"remote", "serve", "--allow-cwd=/tmp"},
			wantCands: nil,
			wantDir:   DirectiveDir,
		},
		{
			name:      "remote serve --listen space uses nofiles",
			args:      []string{"remote", "serve", "--listen", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote serve --port= uses nofiles",
			args:      []string{"remote", "serve", "--port=8080"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote connect flags",
			args:      []string{"remote", "connect", "--o"},
			wantCands: []string{"--output-review"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote connect sandbox completion",
			args:      []string{"remote", "connect", "--sandbox", "agbox-"},
			wantCands: []string{"agbox-dev", "agbox-prod"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote connect --sandbox= completion",
			args:      []string{"remote", "connect", "--sandbox=agbox-"},
			wantCands: []string{"--sandbox=agbox-dev", "--sandbox=agbox-prod"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote connect policy file directive",
			args:      []string{"remote", "connect", "--policy", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote connect --policy= file directive",
			args:      []string{"remote", "connect", "--policy=/tmp/p"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote connect --audit-log file directive",
			args:      []string{"remote", "connect", "--audit-log", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote connect --audit-log= file directive",
			args:      []string{"remote", "connect", "--audit-log=/tmp/audit"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote connect --ask-timeout uses nofiles",
			args:      []string{"remote", "connect", "--ask-timeout", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote connect --max-output= uses nofiles",
			args:      []string{"remote", "connect", "--max-output=1M"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote policy subcommands",
			args:      []string{"remote", "policy", ""},
			wantCands: []string{"init", "check", "test"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote policy init -o file directive",
			args:      []string{"remote", "policy", "init", "-o", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote policy init --output= file directive",
			args:      []string{"remote", "policy", "init", "--output=/tmp/p"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote policy init short and long flags",
			args:      []string{"remote", "policy", "init", "-"},
			wantCands: []string{"-o", "--output", "-f", "--force", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote policy check positional file directive",
			args:      []string{"remote", "policy", "check", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote policy check --policy space uses file directive",
			args:      []string{"remote", "policy", "check", "--policy", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote policy check --policy= uses file directive",
			args:      []string{"remote", "policy", "check", "--policy=/tmp/p"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote policy check suppresses file directive after --policy flag",
			args:      []string{"remote", "policy", "check", "--policy", "/tmp/p.json", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote policy check suppresses file directive after --policy= flag",
			args:      []string{"remote", "policy", "check", "--policy=/tmp/p.json", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote policy test flags before executable",
			args:      []string{"remote", "policy", "test", "--"},
			wantCands: []string{"--policy", "--cwd", "--stdin", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote policy test --policy space uses file directive",
			args:      []string{"remote", "policy", "test", "--policy", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote policy test --policy= uses file directive",
			args:      []string{"remote", "policy", "test", "--policy=/tmp/p"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote policy test --cwd space uses dir directive",
			args:      []string{"remote", "policy", "test", "--cwd", ""},
			wantCands: nil,
			wantDir:   DirectiveDir,
		},
		{
			name:      "remote policy test --cwd= uses dir directive",
			args:      []string{"remote", "policy", "test", "--cwd=/tmp"},
			wantCands: nil,
			wantDir:   DirectiveDir,
		},
		{
			name:      "remote policy test stops suggesting flags after double dash",
			args:      []string{"remote", "policy", "test", "--", "-"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote policy test stops suggesting flags after executable",
			args:      []string{"remote", "policy", "test", "ls", "-"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote policy test stops suggesting flags after policy and executable",
			args:      []string{"remote", "policy", "test", "--policy", "/tmp/p.json", "ls", "-"},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run flags include --remote and --no-remote",
			args:      []string{"run", "--no-r"},
			wantCands: []string{"--no-rules", "--no-remote"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add flags include --remote",
			args:      []string{"service", "add", "web", "--rem"},
			wantCands: []string{"--remote", "--remote-control"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "service add flags include --no-remote",
			args:      []string{"service", "add", "web", "--no-r"},
			wantCands: []string{"--no-rules", "--no-remote"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run flags include proxy options",
			args:      []string{"run", "--proxy"},
			wantCands: []string{"--proxy", "--proxy-policy", "--proxy-opt-in"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run flags include --no-proxy",
			args:      []string{"run", "--no-p"},
			wantCands: []string{"--no-proxy"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --proxy-policy returns file directive",
			args:      []string{"run", "--proxy-policy", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "run --proxy-policy= returns file directive",
			args:      []string{"run", "--proxy-policy=/tmp/p"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "remote connect flags include --no-proxy",
			args:      []string{"remote", "connect", "--no-p"},
			wantCands: []string{"--no-policy", "--no-proxy"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "remote connect flags include --response-review",
			args:      []string{"remote", "connect", "--resp"},
			wantCands: []string{"--response-review"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "review flags include --no-proxy and --no-remote",
			args:      []string{"review", "--no-"},
			wantCands: []string{"--no-policy", "--no-proxy", "--no-remote"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "review --sandbox completes running sandboxes",
			args:      []string{"review", "--sandbox", "ag"},
			wantCands: []string{"agbox-dev", "agbox-prod"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "review --sandbox= completes running sandboxes",
			args:      []string{"review", "--sandbox=ag"},
			wantCands: []string{"--sandbox=agbox-dev", "--sandbox=agbox-prod"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "review --policy returns file directive",
			args:      []string{"review", "--policy", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "review --audit-log= returns file directive",
			args:      []string{"review", "--audit-log=/tmp/a"},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "review --ask-timeout returns nofiles",
			args:      []string{"review", "--ask-timeout", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy lists policy lock unlock subcommands",
			args:      []string{"proxy", ""},
			wantCands: []string{"policy", "lock", "unlock"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy lists init check test diff apply",
			args:      []string{"proxy", "policy", ""},
			wantCands: []string{"init", "check", "test", "diff", "apply"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy init --output returns file directive",
			args:      []string{"proxy", "policy", "init", "--output", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "proxy policy init flags",
			args:      []string{"proxy", "policy", "init", "-"},
			wantCands: []string{"-o", "--output", "-f", "--force", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy check positional returns file directive",
			args:      []string{"proxy", "policy", "check", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "proxy policy check --policy returns file directive",
			args:      []string{"proxy", "policy", "check", "--policy", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "proxy policy test --method lists HTTP methods",
			args:      []string{"proxy", "policy", "test", "--method", "P"},
			wantCands: []string{"POST", "PUT", "PATCH"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy test --method= lists HTTP methods",
			args:      []string{"proxy", "policy", "test", "--method=G"},
			wantCands: []string{"--method=GET"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy test --policy returns file directive",
			args:      []string{"proxy", "policy", "test", "--policy", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "proxy policy test flags",
			args:      []string{"proxy", "policy", "test", "--m"},
			wantCands: []string{"--method"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy lock lists running sandboxes",
			args:      []string{"proxy", "lock", ""},
			wantCands: []string{"agbox-dev", "agbox-prod"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy unlock lists running sandboxes",
			args:      []string{"proxy", "unlock", "agbox-p"},
			wantCands: []string{"agbox-prod"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy diff flags",
			args:      []string{"proxy", "policy", "diff", "-"},
			wantCands: []string{"--json", "--allow-root", "-h", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy diff positionals use file directive",
			args:      []string{"proxy", "policy", "diff", "old.json", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "proxy policy apply flags",
			args:      []string{"proxy", "policy", "apply", "--"},
			wantCands: []string{"--dry-run", "--yes", "--target", "--sandbox", "--json", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy apply --sandbox lists running sandboxes",
			args:      []string{"proxy", "policy", "apply", "--sandbox", ""},
			wantCands: []string{"agbox-dev", "agbox-prod"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy apply --sandbox= lists running sandboxes",
			args:      []string{"proxy", "policy", "apply", "--sandbox=agbox-d"},
			wantCands: []string{"--sandbox=agbox-dev"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "proxy policy apply --target uses file directive",
			args:      []string{"proxy", "policy", "apply", "--target", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "proxy policy apply positional uses file directive",
			args:      []string{"proxy", "policy", "apply", "--dry-run", ""},
			wantCands: nil,
			wantDir:   DirectiveFile,
		},
		{
			name:      "status flags include --json",
			args:      []string{"status", "--"},
			wantCands: []string{"--json", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "dashboard flags",
			args:      []string{"dashboard", "--"},
			wantCands: []string{"--once", "--json", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "scan flags",
			args:      []string{"scan", "--"},
			wantCands: []string{"--json", "--fail-high", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "scan positional uses dir directive",
			args:      []string{"scan", "--fail-high", ""},
			wantCands: nil,
			wantDir:   DirectiveDir,
		},
		{
			name:      "selftest flags",
			args:      []string{"selftest", "--"},
			wantCands: []string{"--json", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "tripwire subcommands",
			args:      []string{"tripwire", ""},
			wantCands: []string{"status", "rotate", "add"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "tripwire flags after subcommand",
			args:      []string{"tripwire", "status", "--"},
			wantCands: []string{"--json", "--allow-root", "--help"},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "run --setup-cmd consumes value",
			args:      []string{"run", "--setup-cmd", ""},
			wantCands: nil,
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share secrets modifier excludes mask-secrets",
			args:      []string{"run", "./proj:secrets,"},
			wantCands: []string{"./proj:secrets,ro", "./proj:secrets,rw", "./proj:secrets,mask", "./proj:secrets,vcs", "./proj:secrets,vcs-hooks", "./proj:secrets,as="},
			wantDir:   DirectiveNoFiles,
		},
		{
			name:      "share mask-secrets modifier excludes secrets",
			args:      []string{"run", "./proj:mask-secrets,"},
			wantCands: []string{"./proj:mask-secrets,ro", "./proj:mask-secrets,rw", "./proj:mask-secrets,mask", "./proj:mask-secrets,vcs", "./proj:mask-secrets,vcs-hooks", "./proj:mask-secrets,as="},
			wantDir:   DirectiveNoFiles,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Complete(tc.args, p)
			if got.Directive != tc.wantDir {
				t.Errorf("Directive = %q, want %q", got.Directive, tc.wantDir)
			}
			if !slices.Equal(got.Candidates, tc.wantCands) {
				t.Errorf("Candidates = %v, want %v", got.Candidates, tc.wantCands)
			}
		})
	}
}
