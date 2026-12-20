package persist

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agbox/internal/config"
	"agbox/internal/msb"
)

func TestAuthCaptureSaveLoadRestoreRoundTripAndSecurity(t *testing.T) {
	guestSrcHome := t.TempDir()
	hostDataDir := filepath.Join(t.TempDir(), "agbox-data")
	guestDstHome := t.TempDir()

	// Exercise exported default-home wrappers.
	if s, err := BuildAuthCaptureScript("opencode"); err != nil || !strings.Contains(s, "/home/agent/.local/share/opencode/auth.json") {
		t.Fatalf("BuildAuthCaptureScript(opencode) = (%q, %v)", s, err)
	}
	if _, err := BuildAuthCaptureScript("invalid"); err == nil {
		t.Error("expected BuildAuthCaptureScript error for unsupported agent")
	}
	if _, err := buildAuthCaptureScriptForHome("opencode", ""); err == nil {
		t.Error("expected error for empty guestHome in buildAuthCaptureScriptForHome")
	}
	if s, err := FormatAuthRestoreScript(AuthBundle{}); err != nil || s != "" {
		t.Fatalf("FormatAuthRestoreScript(empty) = (%q, %v)", s, err)
	}
	if s, err := FormatAuthRestoreScript(AuthBundle{
		Files: []AuthFile{{Agent: "opencode", Name: "auth.json", Data: []byte(`{"ok":true}`)}},
	}); err != nil || !strings.Contains(s, "/home/agent/.local/share/opencode") {
		t.Fatalf("FormatAuthRestoreScript(non-empty) = (%q, %v)", s, err)
	}
	if _, err := formatAuthRestoreScriptForHome(AuthBundle{
		Files: []AuthFile{{Agent: "opencode", Name: "auth.json", Data: []byte(`{"ok":true}`)}},
	}, ""); err == nil {
		t.Error("expected error for empty guestHome in formatAuthRestoreScriptForHome")
	}

	// 1. Populate simulated guest credentials, including an empty 0-byte optional jetski_state.pbtxt file.
	agyDir := filepath.Join(guestSrcHome, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(agyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPayload := []byte("oauth-token-'$(id)'-\"`uname`\"-\nline2-\x00\xff")
	installID := []byte("11111111-2222-3333-4444-555555555555\n")
	statePayload := []byte("user_email: \"dev@example.com\"\n")
	if err := os.WriteFile(filepath.Join(agyDir, "antigravity-oauth-token"), tokenPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agyDir, "installation_id"), installID, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agyDir, "antigravity_state.pbtxt"), statePayload, 0o600); err != nil {
		t.Fatal(err)
	}
	// Empty 0-byte optional file must NOT break capture or ParseAuthCapture.
	if err := os.WriteFile(filepath.Join(agyDir, "jetski_state.pbtxt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	ocDir := filepath.Join(guestSrcHome, ".local", "share", "opencode")
	if err := os.MkdirAll(ocDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ocPayload := []byte(`{"anthropic":{"type":"oauth","refresh":"rt-'$(id)'","access":"at-123"}}` + "\n")
	if err := os.WriteFile(filepath.Join(ocDir, "auth.json"), ocPayload, 0o600); err != nil {
		t.Fatal(err)
	}

	// Unconfigured LoadAuthBundle returns empty bundle without error.
	if emptyB, err := LoadAuthBundle(hostDataDir, []string{"antigravity", "opencode"}); err != nil || !emptyB.IsEmpty() {
		t.Fatalf("LoadAuthBundle(unconfigured) = (%+v, %v)", emptyB, err)
	}

	// 2. Run /bin/sh capture scripts for both agents.
	for _, agent := range []string{"antigravity", "opencode"} {
		capScript, err := buildAuthCaptureScriptForHome(agent, guestSrcHome)
		if err != nil {
			t.Fatalf("buildAuthCaptureScriptForHome(%s): %v", agent, err)
		}
		out, err := exec.Command("/bin/sh", "-c", capScript).Output()
		if err != nil {
			t.Fatalf("capture sh(%s) failed: %v", agent, err)
		}
		bundle, err := ParseAuthCapture(agent, string(out))
		if err != nil {
			t.Fatalf("ParseAuthCapture(%s): %v", agent, err)
		}
		if err := SaveAuthBundle(hostDataDir, bundle); err != nil {
			t.Fatalf("SaveAuthBundle(%s): %v", agent, err)
		}
	}

	// 3. Verify AuthStatus and host file permissions (0600).
	st, err := AuthStatus(hostDataDir)
	if err != nil || !st["antigravity"] || !st["opencode"] {
		t.Fatalf("AuthStatus = %+v, %v", st, err)
	}
	hostTokenInfo, err := os.Lstat(filepath.Join(hostDataDir, "auth", "antigravity", "antigravity-oauth-token"))
	if err != nil || hostTokenInfo.Mode().Perm() != 0o600 {
		t.Fatalf("host token mode = %v, err=%v", hostTokenInfo, err)
	}

	// 4. Plant a pre-existing symlink at the destination guest token path to verify restore unlinks it.
	canary := filepath.Join(t.TempDir(), "host-victim")
	if err := os.WriteFile(canary, []byte("DO-NOT-OVERWRITE"), 0o600); err != nil {
		t.Fatal(err)
	}
	dstAgyDir := filepath.Join(guestDstHome, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(dstAgyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary, filepath.Join(dstAgyDir, "antigravity-oauth-token")); err != nil {
		t.Fatal(err)
	}

	// 5. Load bundle and run /bin/sh restore over stdin.
	loaded, err := LoadAuthBundle(hostDataDir, []string{"antigravity", "opencode", "", "opencode"})
	if err != nil || len(loaded.Files) != 4 {
		t.Fatalf("LoadAuthBundle = %d files, err=%v", len(loaded.Files), err)
	}
	restoreScript, err := formatAuthRestoreScriptForHome(loaded, guestDstHome)
	if err != nil {
		t.Fatalf("formatAuthRestoreScriptForHome: %v", err)
	}
	cmd := exec.Command("/bin/sh")
	cmd.Stdin = strings.NewReader(restoreScript)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restore sh failed: %v, out=%s", err, string(out))
	}

	canaryBytes, err := os.ReadFile(canary)
	if err != nil {
		t.Fatal(err)
	}
	if string(canaryBytes) != "DO-NOT-OVERWRITE" {
		t.Fatalf("CRITICAL: restore script followed symlink and overwrote %s", canary)
	}
	restoredTokenPath := filepath.Join(dstAgyDir, "antigravity-oauth-token")
	restoredInfo, err := os.Lstat(restoredTokenPath)
	if err != nil || !restoredInfo.Mode().IsRegular() || restoredInfo.Mode().Perm() != 0o600 {
		t.Fatalf("restored token Lstat = %v, err=%v", restoredInfo, err)
	}
	gotToken, err := os.ReadFile(restoredTokenPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotToken, tokenPayload) {
		t.Errorf("restored token bytes mismatch: got %q, want %q", gotToken, tokenPayload)
	}
	gotOC, err := os.ReadFile(filepath.Join(guestDstHome, ".local", "share", "opencode", "auth.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotOC, ocPayload) {
		t.Errorf("restored opencode auth.json mismatch: got %q, want %q", gotOC, ocPayload)
	}

	// Planted symlinks at guestHome or parent directories (.gemini or .gemini/antigravity-cli) must abort restore.
	victimDir := t.TempDir()
	symGuestHome := filepath.Join(t.TempDir(), "sym-home")
	if err := os.Symlink(victimDir, symGuestHome); err != nil {
		t.Fatal(err)
	}
	symHomeScript, err := formatAuthRestoreScriptForHome(loaded, symGuestHome)
	if err != nil {
		t.Fatal(err)
	}
	symHomeCmd := exec.Command("/bin/sh")
	symHomeCmd.Stdin = strings.NewReader(symHomeScript)
	if _, err := symHomeCmd.CombinedOutput(); err == nil {
		t.Fatal("expected restore script to reject symlinked guestHome")
	}

	parentSymHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(parentSymHome, ".gemini"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(parentSymHome, ".gemini", "antigravity-cli")); err != nil {
		t.Fatal(err)
	}
	parentSymScript, err := formatAuthRestoreScriptForHome(loaded, parentSymHome)
	if err != nil {
		t.Fatal(err)
	}
	parentSymCmd := exec.Command("/bin/sh")
	parentSymCmd.Stdin = strings.NewReader(parentSymScript)
	if _, err := parentSymCmd.CombinedOutput(); err == nil {
		t.Fatal("expected restore script to reject symlinked .gemini/antigravity-cli parent directory")
	}
	if _, err := os.Lstat(filepath.Join(victimDir, "antigravity-oauth-token")); !os.IsNotExist(err) {
		t.Fatalf("CRITICAL: restore wrote secret through symlinked parent directory into %s", victimDir)
	}

	// Re-saving antigravity bundle without optional installation_id deletes stale installation_id on host.
	reAuthBundle := AuthBundle{
		Files: []AuthFile{{Agent: "antigravity", Name: "antigravity-oauth-token", Data: []byte("fresh-token")}},
	}
	if err := SaveAuthBundle(hostDataDir, reAuthBundle); err != nil {
		t.Fatalf("SaveAuthBundle(reAuth): %v", err)
	}
	if _, err := os.Lstat(filepath.Join(hostDataDir, "auth", "antigravity", "installation_id")); !os.IsNotExist(err) {
		t.Errorf("expected stale installation_id removed after re-auth, got err=%v", err)
	}

	// 6. Security rejections: guest symlink during capture, 3-field empty optional line, invalid base64, oversized, invalid JSON, duplicate, mismatch.
	symHome := t.TempDir()
	symAgy := filepath.Join(symHome, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(symAgy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary, filepath.Join(symAgy, "antigravity-oauth-token")); err != nil {
		t.Fatal(err)
	}
	symScript, err := buildAuthCaptureScriptForHome("antigravity", symHome)
	if err != nil {
		t.Fatal(err)
	}
	symCmd := exec.Command("/bin/sh", "-c", symScript)
	var symStdout, symStderr bytes.Buffer
	symCmd.Stdout = &symStdout
	symCmd.Stderr = &symStderr
	symErr := symCmd.Run()
	if symErr == nil {
		t.Error("expected capture script to fail closed on symlinked guest token")
	}
	if !strings.Contains(symStderr.String(), "SYMLINK antigravity antigravity-oauth-token") {
		t.Errorf("expected symlink diagnostic on stderr, got stdout=%q stderr=%q", symStdout.String(), symStderr.String())
	}
	if _, err := ParseAuthCapture("antigravity", "SYMLINK antigravity antigravity-oauth-token\n"); err == nil || !strings.Contains(err.Error(), "refusing symlinked") {
		t.Errorf("expected ParseAuthCapture SYMLINK error, got %v", err)
	}

	validB64 := base64.StdEncoding.EncodeToString([]byte("secret"))
	threeFieldOut := "FILE antigravity antigravity-oauth-token " + validB64 + "\nFILE antigravity installation_id \n"
	if b3, err := ParseAuthCapture("antigravity", threeFieldOut); err != nil || len(b3.Files) != 1 {
		t.Errorf("expected 3-field empty optional line accepted, got (%+v, %v)", b3, err)
	}

	bigB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), maxAuthFileBytes+1))
	for _, badCap := range []string{
		"",
		"BOGUS line",
		"FILE opencode auth.json " + validB64, // agent mismatch for antigravity
		"FILE antigravity ../../.bashrc " + validB64,
		"FILE antigravity antigravity-oauth-token !!!not-base64!!!",
		"FILE antigravity antigravity-oauth-token " + bigB64,
		"FILE antigravity antigravity-oauth-token " + validB64 + "\nFILE antigravity antigravity-oauth-token " + validB64,
	} {
		if _, err := ParseAuthCapture("antigravity", badCap); err == nil {
			t.Errorf("expected ParseAuthCapture(antigravity) error for %q", badCap)
		}
	}
	emptyJSON := base64.StdEncoding.EncodeToString([]byte("{}"))
	if _, err := ParseAuthCapture("opencode", "FILE opencode auth.json "+emptyJSON+"\n"); err == nil {
		t.Error("expected ParseAuthCapture to reject empty JSON object in auth.json")
	}
	badJSON := base64.StdEncoding.EncodeToString([]byte("not-json"))
	if _, err := ParseAuthCapture("opencode", "FILE opencode auth.json "+badJSON+"\n"); err == nil {
		t.Error("expected ParseAuthCapture to reject invalid JSON in auth.json")
	}
	if err := SaveAuthBundle(hostDataDir, AuthBundle{}); err == nil {
		t.Error("expected SaveAuthBundle error on empty bundle")
	}
	if err := SaveAuthBundle(hostDataDir, AuthBundle{Files: []AuthFile{{Agent: "opencode", Name: "evil", Data: []byte("x")}}}); err == nil {
		t.Error("expected SaveAuthBundle error on non-allowlisted file")
	}
	if _, err := LoadAuthBundle("", []string{"opencode"}); err == nil {
		t.Error("expected LoadAuthBundle error on empty dataDir")
	}

	// 7. RemoveAuth(opencode) keeps antigravity intact, LoadAuthBundle(both) returns only antigravity, and symlinked auth dir fails closed.
	if err := RemoveAuth(hostDataDir, "opencode"); err != nil {
		t.Fatalf("RemoveAuth(opencode): %v", err)
	}
	bothPartial, err := LoadAuthBundle(hostDataDir, []string{"antigravity", "opencode"})
	if err != nil || len(bothPartial.Files) != 1 || bothPartial.Files[0].Agent != "antigravity" {
		t.Fatalf("LoadAuthBundle(both with one configured) = (%+v, %v)", bothPartial, err)
	}
	st2, err := AuthStatus(hostDataDir)
	if err != nil || !st2["antigravity"] || st2["opencode"] {
		t.Fatalf("AuthStatus after RemoveAuth(opencode) = %+v, %v", st2, err)
	}

	hostTokenFile := filepath.Join(hostDataDir, "auth", "antigravity", "antigravity-oauth-token")
	if err := os.Remove(hostTokenFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary, hostTokenFile); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthBundle(hostDataDir, []string{"antigravity"}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected LoadAuthBundle symlink error, got: %v", err)
	}
	if err := os.Remove(hostTokenFile); err != nil {
		t.Fatal(err)
	}

	if err := RemoveAuth(hostDataDir, "invalid-agent"); err == nil || !strings.Contains(err.Error(), "unknown logout target") {
		t.Errorf("expected unknown logout target error, got: %v", err)
	}
	if err := RemoveAuth(hostDataDir, ""); err != nil {
		t.Fatalf("RemoveAuth(all): %v", err)
	}

	// RemoveAuth fails closed when auth directory is a symlink.
	symDataDir := filepath.Join(t.TempDir(), "sym-auth-data")
	if err := os.MkdirAll(symDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(symDataDir, "auth")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveAuth(symDataDir, "all"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected RemoveAuth to reject symlinked auth directory, got %v", err)
	}
}

func TestGlobalSkillsInstallInspectRemoveAndSecurity(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	skillsDir := filepath.Join(dataDir, "skills")

	got, err := InspectSkillsDir(skillsDir)
	if err != nil || len(got) != 0 {
		t.Fatalf("InspectSkillsDir(missing) = %v, %v", got, err)
	}

	srcRoot := t.TempDir()
	mySkill := filepath.Join(srcRoot, "code-review")
	if err := os.MkdirAll(filepath.Join(mySkill, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mySkill, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mySkill, ".git", "config"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mySkill, "SKILL.md"), []byte("---\nname: code-review\ndescription: Review code.\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mySkill, "scripts", "lint.sh"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	installed, err := InstallSkill(skillsDir, filepath.Join(mySkill, "SKILL.md"), false)
	if err != nil || installed != "code-review" {
		t.Fatalf("InstallSkill = %q, %v", installed, err)
	}
	if _, err := InstallSkill(skillsDir, mySkill, false); err == nil {
		t.Error("expected duplicate InstallSkill without --force to fail")
	}

	// Update SKILL.md and replace atomically via backup swap with --force.
	if err := os.WriteFile(filepath.Join(mySkill, "SKILL.md"), []byte("---\nname: code-review\ndescription: Updated.\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallSkill(skillsDir, mySkill, true); err != nil {
		t.Fatalf("InstallSkill(--force): %v", err)
	}
	updatedBytes, err := os.ReadFile(filepath.Join(skillsDir, "code-review", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updatedBytes), "Updated.") {
		t.Errorf("expected updated SKILL.md after --force, got %q", string(updatedBytes))
	}
	if _, err := os.Lstat(filepath.Join(skillsDir, "code-review", ".git")); !os.IsNotExist(err) {
		t.Error("expected .git inside skill source to be stripped on install")
	}
	scriptInfo, err := os.Lstat(filepath.Join(skillsDir, "code-review", "scripts", "lint.sh"))
	if err != nil || scriptInfo.Mode().Perm() != 0o755 {
		t.Errorf("lint.sh mode = %v, err=%v", scriptInfo, err)
	}

	names, err := InspectSkillsDir(skillsDir)
	if err != nil || !slices.Equal(names, []string{"code-review"}) {
		t.Fatalf("InspectSkillsDir = %v, %v", names, err)
	}

	// Reject non-SKILL.md file path, empty path, symlink in source, and > maxSkillFiles.
	if _, err := InstallSkill(skillsDir, "", true); err == nil {
		t.Error("expected error for empty skill srcPath")
	}
	otherFile := filepath.Join(mySkill, "scripts", "lint.sh")
	if _, err := InstallSkill(skillsDir, otherFile, true); err == nil {
		t.Error("expected error when passing non-SKILL.md file path")
	}
	symSkill := filepath.Join(srcRoot, "sym-skill")
	if err := os.MkdirAll(symSkill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(symSkill, "SKILL.md"), []byte("# Sym\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(symSkill, "leak")); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallSkill(skillsDir, symSkill, true); err == nil {
		t.Error("expected InstallSkill to reject symlink in source")
	}

	floodSkill := filepath.Join(srcRoot, "flood-skill")
	if err := os.MkdirAll(floodSkill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(floodSkill, "SKILL.md"), []byte("# Flood\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := range maxSkillFiles + 1 {
		if err := os.WriteFile(filepath.Join(floodSkill, "f"+strconv.Itoa(i)+".txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := InstallSkill(skillsDir, floodSkill, true); err == nil {
		t.Error("expected InstallSkill to reject skill exceeding maxSkillFiles")
	}

	// Security checks: symlink inside skillsDir, FIFO inside skillsDir, and symlinked skill entry on RemoveSkill.
	symLink := filepath.Join(skillsDir, "code-review", "escape")
	if err := os.Symlink("/etc/passwd", symLink); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectSkillsDir(skillsDir); err == nil {
		t.Error("expected InspectSkillsDir to reject symlink inside skillsDir")
	}
	if err := os.Remove(symLink); err != nil {
		t.Fatal(err)
	}

	fifoPath := filepath.Join(skillsDir, "code-review", "pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, err := InspectSkillsDir(skillsDir); err == nil {
		t.Error("expected InspectSkillsDir to reject FIFO inside skillsDir")
	}
	if err := os.Remove(fifoPath); err != nil {
		t.Fatal(err)
	}

	symSkillEntry := filepath.Join(skillsDir, "sym-entry")
	if err := os.Symlink(mySkill, symSkillEntry); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSkill(skillsDir, "sym-entry"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected RemoveSkill to reject symlinked skill entry, got %v", err)
	}
	if err := os.Remove(symSkillEntry); err != nil {
		t.Fatal(err)
	}

	for _, badDir := range []string{"", "/tmp/bad:dir/skills", "/tmp/bad,dir/skills", "/tmp/bad\ndir/skills"} {
		if _, err := InspectSkillsDir(badDir); err == nil {
			t.Errorf("expected InspectSkillsDir(%q) to fail", badDir)
		}
	}

	for _, bad := range []string{"", ".git", ".jj", "-bad", "bad/slash", "bad..dot", strings.Repeat("s", 64)} {
		if _, err := validateSkillName(bad); err == nil {
			t.Errorf("expected validateSkillName(%q) to fail", bad)
		}
	}

	if err := RemoveSkill(skillsDir, "code-review"); err != nil {
		t.Fatalf("RemoveSkill: %v", err)
	}
	if err := RemoveSkill(skillsDir, "code-review"); err == nil {
		t.Error("expected RemoveSkill on missing skill to fail")
	}

	noMDSrc := filepath.Join(srcRoot, "no-md-skill")
	if err := os.MkdirAll(noMDSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	freshSkillsDir := filepath.Join(t.TempDir(), "skills-fresh")
	if _, err := InstallSkill(freshSkillsDir, noMDSrc, false); err == nil {
		t.Error("expected InstallSkill to fail when SKILL.md is missing")
	}
	if entries, err := os.ReadDir(freshSkillsDir); err == nil && len(entries) > 0 {
		t.Errorf("expected clean skillsDir after failed install, got %d entries", len(entries))
	}

	strayFile := filepath.Join(skillsDir, "stray.txt")
	if err := os.WriteFile(strayFile, []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectSkillsDir(skillsDir); err == nil {
		t.Error("expected InspectSkillsDir to reject non-directory file")
	}
	if err := os.Remove(strayFile); err != nil {
		t.Fatal(err)
	}

	hiddenDir := filepath.Join(skillsDir, ".hidden")
	if err := os.MkdirAll(hiddenDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectSkillsDir(skillsDir); err == nil {
		t.Error("expected InspectSkillsDir to reject hidden directory")
	}
	if err := os.RemoveAll(hiddenDir); err != nil {
		t.Fatal(err)
	}
}

func TestProfileLockMetadataAndSessionIDValidation(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")

	for _, okName := range []string{"default", "work-1", "oss_review"} {
		got, err := ValidateProfileName(okName)
		if err != nil || got != okName {
			t.Fatalf("ValidateProfileName(%q) = %q, %v", okName, got, err)
		}
		vol := FormatProfileVolumeName(okName)
		if !IsProfileVolumeName(vol) {
			t.Errorf("expected IsProfileVolumeName(%q) to be true", vol)
		}
	}
	for _, badName := range []string{"", "-bad", "bad/slash", "bad space", strings.Repeat("x", 49)} {
		if _, err := ValidateProfileName(badName); err == nil {
			t.Errorf("expected ValidateProfileName(%q) to fail", badName)
		}
		if _, err := LockProfile(dataDir, badName); err == nil {
			t.Errorf("expected LockProfile(%q) to fail", badName)
		}
		if err := RemoveProfileDir(dataDir, badName); err == nil {
			t.Errorf("expected RemoveProfileDir(%q) to fail", badName)
		}
	}
	if IsProfileVolumeName("other-vol") || IsProfileVolumeName("agbox-profile-") {
		t.Error("expected non-profile volume names to return false")
	}

	// Exclusive flock sits at profiles/.<name>.lock outside profiles/<name>,
	// so holding lock1 while calling RemoveProfileDir continues blocking concurrent LockProfile.
	if err := SaveProfileMeta(dataDir, ProfileMeta{Name: "work", Size: "10G"}); err != nil {
		t.Fatalf("SaveProfileMeta: %v", err)
	}
	lock1, err := LockProfile(dataDir, "work")
	if err != nil {
		t.Fatalf("LockProfile(1): %v", err)
	}
	if _, err := LockProfile(dataDir, "work"); err == nil || !strings.Contains(err.Error(), "holds the lock on profile") {
		t.Fatalf("expected EWOULDBLOCK lock message, got %v", err)
	}
	if err := RemoveProfileDir(dataDir, "work"); err != nil {
		t.Fatalf("RemoveProfileDir while locked: %v", err)
	}
	if _, err := LockProfile(dataDir, "work"); err == nil {
		t.Fatal("expected LockProfile(work) to remain blocked after RemoveProfileDir until lock1.Unlock()")
	}

	lockOther, err := LockProfile(dataDir, "oss")
	if err != nil {
		t.Fatalf("LockProfile(oss): %v", err)
	}
	if err := lockOther.Unlock(); err != nil {
		t.Fatalf("lockOther.Unlock: %v", err)
	}

	if err := lock1.Unlock(); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	// Double Unlock is a safe no-op.
	if err := lock1.Unlock(); err != nil {
		t.Fatalf("second Unlock: %v", err)
	}
	var nilLock *ProfileLock
	if err := nilLock.Unlock(); err != nil {
		t.Fatalf("nil Unlock: %v", err)
	}

	lock2, err := LockProfile(dataDir, "work")
	if err != nil {
		t.Fatalf("LockProfile after Unlock failed: %v", err)
	}
	if err := lock2.Unlock(); err != nil {
		t.Fatalf("lock2.Unlock: %v", err)
	}

	// Symlinked lock file fails closed.
	lockSym := filepath.Join(dataDir, "profiles", ".symprof.lock")
	if err := os.Symlink("/etc/passwd", lockSym); err != nil {
		t.Fatal(err)
	}
	if _, err := LockProfile(dataDir, "symprof"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected LockProfile to reject symlinked lock file, got %v", err)
	}
	if err := os.Remove(lockSym); err != nil {
		t.Fatal(err)
	}

	fixedTime := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	if err := saveProfileMetaAt(dataDir, ProfileMeta{Name: "work", Size: "10G"}, func() time.Time { return fixedTime }); err != nil {
		t.Fatalf("saveProfileMetaAt: %v", err)
	}
	if err := SaveProfileMeta(dataDir, ProfileMeta{Name: "alpha", Size: "20G"}); err != nil {
		t.Fatalf("SaveProfileMeta: %v", err)
	}
	// Directory without profile.json is skipped cleanly.
	if err := os.MkdirAll(filepath.Join(dataDir, "profiles", "emptyprof"), 0o700); err != nil {
		t.Fatal(err)
	}
	profiles, err := ListProfiles(dataDir)
	if err != nil || len(profiles) != 2 || profiles[0].Name != "alpha" || profiles[1].Name != "work" || profiles[1].CreatedAt != "2026-05-01T12:00:00Z" {
		t.Fatalf("ListProfiles = %+v, %v", profiles, err)
	}

	// Corrupt profile.json and mismatched pm.Name fail closed in ListProfiles.
	badDir := filepath.Join(dataDir, "profiles", "corrupt")
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "profile.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListProfiles(dataDir); err == nil {
		t.Error("expected ListProfiles error on corrupt profile.json")
	}
	if err := os.WriteFile(filepath.Join(badDir, "profile.json"), []byte(`{"name":"wrong","volume":"agbox-profile-corrupt","size":"10G"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListProfiles(dataDir); err == nil || !strings.Contains(err.Error(), "name mismatch") {
		t.Errorf("expected ListProfiles error on name mismatch, got %v", err)
	}
	if err := os.RemoveAll(badDir); err != nil {
		t.Fatal(err)
	}

	// Symlinked profile directory rejected by ListProfiles and RemoveProfileDir.
	symProfDir := filepath.Join(dataDir, "profiles", "symdir")
	if err := os.Symlink(t.TempDir(), symProfDir); err != nil {
		t.Fatal(err)
	}
	if _, err := ListProfiles(dataDir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected ListProfiles to reject symlinked profile dir, got %v", err)
	}
	if err := RemoveProfileDir(dataDir, "symdir"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected RemoveProfileDir to reject symlinked profile dir, got %v", err)
	}
	if err := os.Remove(symProfDir); err != nil {
		t.Fatal(err)
	}

	// ProfileSettings round-trip through SaveProfileMeta and LoadProfileMeta.
	withSettings := ProfileMeta{
		Name: "cfgprof",
		Size: "10G",
		Settings: &ProfileSettings{
			CPUs:       "8",
			Memory:     "16G",
			Shares:     []string{"/home/alice/proj:rw,mask,as=proj"},
			ShareHub:   true,
			Remote:     true,
			Proxy:      true,
			NoAuth:     false,
			NoRules:    true,
			DefaultVCS: config.VCSMask,
			MaskMode:   config.MaskStrict,
		},
	}
	if err := SaveProfileMeta(dataDir, withSettings); err != nil {
		t.Fatalf("SaveProfileMeta(withSettings): %v", err)
	}
	loaded, err := LoadProfileMeta(dataDir, "cfgprof")
	if err != nil {
		t.Fatalf("LoadProfileMeta(cfgprof): %v", err)
	}
	if loaded.Settings == nil || loaded.Settings.CPUs != "8" || loaded.Settings.Memory != "16G" || len(loaded.Settings.Shares) != 1 || !loaded.Settings.Remote || !loaded.Settings.NoRules {
		t.Fatalf("LoadProfileMeta settings mismatch: %+v", loaded.Settings)
	}
	if _, err := LoadProfileMeta(dataDir, "nonexistent"); !os.IsNotExist(err) {
		t.Fatalf("expected os.ErrNotExist for nonexistent profile, got %v", err)
	}

	if err := RemoveProfileDir(dataDir, "alpha"); err != nil {
		t.Fatalf("RemoveProfileDir: %v", err)
	}

	profScript := BuildGuestProfileMountScript()
	if !strings.HasSuffix(strings.TrimSpace(profScript), "sync") {
		t.Errorf("profile mount script should end with sync, got %q", profScript)
	}
	for _, forbidden := range []string{
		"/home/agent/.gemini/config/skills",
		"/home/agent/.config/opencode",
		"mcp_config.json",
	} {
		if strings.Contains(profScript, forbidden) {
			t.Errorf("profile mount script should not bind global executable config %q", forbidden)
		}
	}

	for _, validID := range []string{"1c2a8c1e-6b56-4971-8429-ad0252c024a7", "ses_abc123"} {
		if got, err := ValidateSessionID(validID); err != nil || got != validID {
			t.Errorf("ValidateSessionID(%q) = %q, %v", validID, got, err)
		}
	}
	for _, badID := range []string{"", ".", "..", "-flag", "bad;id", "a/b", `a\b`, "has space", "line\nbreak", strings.Repeat("a", 129)} {
		if _, err := ValidateSessionID(badID); err == nil {
			t.Errorf("expected ValidateSessionID(%q) to fail", badID)
		}
	}
}

func TestGlobalRulesInstallInspectStageAndSecurity(t *testing.T) {
	base := t.TempDir()
	rulesDir := filepath.Join(base, "data", "rules")
	srcDir := filepath.Join(base, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Non-existent rulesDir returns nil, nil on InspectRulesDir and nil on RemoveAllRules.
	if names, err := InspectRulesDir(rulesDir); err != nil || len(names) != 0 {
		t.Fatalf("InspectRulesDir(missing) = (%v, %v), want (nil, nil)", names, err)
	}
	if err := RemoveAllRules(rulesDir); err != nil {
		t.Fatalf("RemoveAllRules(missing) = %v, want nil", err)
	}

	for _, badRuleName := range []string{"", ".md", "-bad", ".bad", "bad/name", "bad$name", strings.Repeat("r", 64)} {
		if _, err := ValidateRuleName(badRuleName); err == nil {
			t.Errorf("expected ValidateRuleName(%q) to fail", badRuleName)
		}
	}

	agentsSrc := filepath.Join(srcDir, "AGENTS.md")
	alwaysSrc := filepath.Join(srcDir, "testing.md")
	globSrc := filepath.Join(srcDir, "go-style.md")
	if err := os.WriteFile(agentsSrc, []byte("# Core Standards\nRun gofmt.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alwaysSrc, []byte("---\ntrigger: always_on\n---\n# Testing\nRun go test -race.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(globSrc, []byte("---\ntrigger: glob\nglobs: [\"*.go\"]\n---\n# Go Glob Rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if name, sz, err := InstallRule(rulesDir, agentsSrc, "", false); err != nil || name != "AGENTS" || sz == 0 {
		t.Fatalf("InstallRule(AGENTS.md) = (%q, %d, %v)", name, sz, err)
	}
	if _, _, err := InstallRule(rulesDir, agentsSrc, "", false); err == nil {
		t.Fatal("expected duplicate InstallRule without force to fail")
	}
	if _, _, err := InstallRule(rulesDir, agentsSrc, "", true); err != nil {
		t.Fatalf("InstallRule(force=true) failed: %v", err)
	}
	if name, _, err := InstallRule(rulesDir, alwaysSrc, "", false); err != nil || name != "testing" {
		t.Fatalf("InstallRule(testing.md) = (%q, %v)", name, err)
	}
	if name, _, err := InstallRule(rulesDir, globSrc, "go-style.md", false); err != nil || name != "go-style" {
		t.Fatalf("InstallRule(go-style.md) = (%q, %v)", name, err)
	}
	if _, _, err := InstallRule(rulesDir, agentsSrc, "   ", true); err == nil {
		t.Error("expected InstallRule with whitespace overrideName to fail")
	}

	crlfSrc := filepath.Join(srcDir, "crlf-rule.md")
	crlfContent := "---\r\ntrigger: model_decision\r\ndescription: decision rule\r\n---\r\n# CRLF Rule Content\r\n"
	if err := os.WriteFile(crlfSrc, []byte(crlfContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if name, _, err := InstallRule(rulesDir, crlfSrc, "", false); err != nil || name != "crlf-rule" {
		t.Fatalf("InstallRule(crlfSrc) = (%q, %v)", name, err)
	}

	manualSrc := filepath.Join(srcDir, "manual-rule.md")
	manualContent := "---\r\ntrigger: manual\r\ndescription: manual rule\r\n---\r\n# Manual Rule Content\r\n"
	if err := os.WriteFile(manualSrc, []byte(manualContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if name, _, err := InstallRule(rulesDir, manualSrc, "", false); err != nil || name != "manual-rule" {
		t.Fatalf("InstallRule(manualSrc) = (%q, %v)", name, err)
	}

	names, err := InspectRulesDir(rulesDir)
	if err != nil || !slices.Equal(names, []string{"AGENTS", "crlf-rule", "go-style", "manual-rule", "testing"}) {
		t.Fatalf("InspectRulesDir = (%v, %v)", names, err)
	}
	rawAgents, err := ReadRule(rulesDir, "AGENTS.md")
	if err != nil || !strings.Contains(string(rawAgents), "Core Standards") {
		t.Fatalf("ReadRule(AGENTS.md) = (%q, %v)", string(rawAgents), err)
	}
	if _, err := ReadRule(rulesDir, "missing-rule"); err == nil {
		t.Error("expected ReadRule error on missing rule")
	}
	if err := RemoveRule(rulesDir, "missing-rule"); err == nil {
		t.Error("expected RemoveRule error on missing rule")
	}

	// Execute buildGuestRulesStageScript via /bin/sh and verify combined AGENTS.md and modular rules/*.md.
	stageDir := filepath.Join(base, "staged")
	stageCmd := exec.Command("/bin/sh", "-c", buildGuestRulesStageScript(rulesDir, stageDir))
	if out, sErr := stageCmd.CombinedOutput(); sErr != nil {
		t.Fatalf("buildGuestRulesStageScript failed: %v (%s)", sErr, string(out))
	}
	combined, err := os.ReadFile(filepath.Join(stageDir, "AGENTS.md"))
	if err != nil {
		t.Fatalf("read staged AGENTS.md: %v", err)
	}
	combinedStr := string(combined)
	if !strings.Contains(combinedStr, "# Core Standards") || !strings.Contains(combinedStr, "# Testing") {
		t.Errorf("staged AGENTS.md missing expected content: %q", combinedStr)
	}
	if strings.Contains(combinedStr, "trigger: always_on") || strings.Contains(combinedStr, "Go Glob Rule") {
		t.Errorf("staged AGENTS.md leaked frontmatter or glob rule: %q", combinedStr)
	}
	if strings.Contains(combinedStr, "CRLF Rule Content") || strings.Contains(combinedStr, "Manual Rule Content") {
		t.Errorf("staged AGENTS.md leaked modular rule body: %q", combinedStr)
	}
	if strings.Index(combinedStr, "# Core Standards") > strings.Index(combinedStr, "# Testing") {
		t.Errorf("expected AGENTS.md priority content before testing.md: %q", combinedStr)
	}
	if globStaged, err := os.ReadFile(filepath.Join(stageDir, "rules", "go-style.md")); err != nil || !strings.Contains(string(globStaged), "trigger: glob") {
		t.Errorf("staged modular rule = (%q, %v)", string(globStaged), err)
	}

	// Symlink inside guest rules mount prints clear error and exits non-zero in buildGuestRulesStageScript.
	symStageSrc := filepath.Join(base, "sym-stage-src")
	if err := os.MkdirAll(symStageSrc, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(symStageSrc, "evil.md")); err != nil {
		t.Fatal(err)
	}
	symStageOut, symStageErr := exec.Command("/bin/sh", "-c", buildGuestRulesStageScript(symStageSrc, filepath.Join(base, "sym-staged"))).CombinedOutput()
	if symStageErr == nil || !strings.Contains(string(symStageOut), "rejects symlinked rule") {
		t.Errorf("expected buildGuestRulesStageScript symlink error message, got err=%v out=%q", symStageErr, string(symStageOut))
	}

	// Boundary rejections: empty 0-byte, whitespace-only, binary NUL, oversize, non-.md, uppercase .MD, directory, symlink.
	zeroSrc := filepath.Join(srcDir, "zero.md")
	wsSrc := filepath.Join(srcDir, "ws.md")
	nulSrc := filepath.Join(srcDir, "nul.md")
	bigSrc := filepath.Join(srcDir, "big.md")
	txtSrc := filepath.Join(srcDir, "plain.txt")
	upperSrc := filepath.Join(srcDir, "UPPER.MD")
	if err := os.WriteFile(zeroSrc, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wsSrc, []byte("  \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nulSrc, []byte("bad\x00rule"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bigSrc, bytes.Repeat([]byte("a"), maxRuleFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(txtSrc, []byte("# Plain\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upperSrc, []byte("# Upper\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, badFile := range []string{"", srcDir, zeroSrc, wsSrc, nulSrc, bigSrc, txtSrc, upperSrc} {
		if _, _, bErr := InstallRule(rulesDir, badFile, "", true); bErr == nil {
			t.Errorf("expected InstallRule(%s) to fail", badFile)
		}
	}
	if name, _, nErr := InstallRule(rulesDir, txtSrc, "from-txt", false); nErr != nil || name != "from-txt" {
		t.Errorf("InstallRule(plain.txt --name from-txt) = (%q, %v)", name, nErr)
	}

	// Uppercase .MD file, subdirectory, or symlink inside rulesDir fails InspectRulesDir and RemoveAllRules.
	upperInDir := filepath.Join(rulesDir, "BadCase.MD")
	if err := os.WriteFile(upperInDir, []byte("# Bad\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectRulesDir(rulesDir); err == nil {
		t.Error("expected InspectRulesDir to reject uppercase .MD file")
	}
	if err := os.Remove(upperInDir); err != nil {
		t.Fatal(err)
	}

	subInRules := filepath.Join(rulesDir, "subdir")
	if err := os.MkdirAll(subInRules, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveAllRules(rulesDir); err == nil {
		t.Error("expected RemoveAllRules to reject subdirectory inside rulesDir")
	}
	if err := os.RemoveAll(subInRules); err != nil {
		t.Fatal(err)
	}

	symRule := filepath.Join(rulesDir, "evil.md")
	if err := os.Symlink("/etc/passwd", symRule); err != nil {
		t.Fatal(err)
	}
	if _, sErr := InspectRulesDir(rulesDir); sErr == nil {
		t.Fatal("expected InspectRulesDir to reject symlink inside rulesDir")
	}
	if err := RemoveRule(rulesDir, "evil"); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected RemoveRule to reject symlinked rule, got %v", err)
	}
	if err := os.Remove(symRule); err != nil {
		t.Fatal(err)
	}

	if err := RemoveRule(rulesDir, "from-txt"); err != nil {
		t.Fatalf("RemoveRule: %v", err)
	}
	if err := RemoveAllRules(rulesDir); err != nil {
		t.Fatalf("RemoveAllRules: %v", err)
	}
	if left, err := InspectRulesDir(rulesDir); err != nil || len(left) != 0 {
		t.Fatalf("InspectRulesDir after RemoveAllRules = (%v, %v)", left, err)
	}
}

func TestAgentsCacheInstallInspectRemoveAndSecurity(t *testing.T) {
	base := t.TempDir()
	agentsDir := filepath.Join(base, "agents")

	if _, err := agentBinName("unknown"); err == nil {
		t.Error("expected agentBinName error on unknown agent")
	}
	for _, badDir := range []string{"", "/tmp/bad:agents", "/tmp/bad,agents", "/tmp/bad\nagents"} {
		if err := EnsureAgentsDir(badDir); err == nil {
			t.Errorf("expected EnsureAgentsDir(%q) to fail", badDir)
		}
	}
	if got, err := InspectAgentsDir(""); err != nil || got != nil {
		t.Errorf("InspectAgentsDir(empty) = (%v, %v)", got, err)
	}
	if got, err := InspectAgentsDir(agentsDir); err != nil || len(got) != 0 {
		t.Fatalf("InspectAgentsDir(missing) = (%v, %v)", got, err)
	}

	agyELF := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("A"), 128)...)
	ocELF := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("O"), 160)...)

	cwInit, err := NewAgentBinaryCaptureWriter(agentsDir, "antigravity")
	if err != nil {
		t.Fatalf("NewAgentBinaryCaptureWriter: %v", err)
	}
	fixedClock := time.Date(2026, 6, 15, 10, 30, 0, 0, time.UTC)
	cwInit.Now = func() time.Time { return fixedClock }
	if _, err := cwInit.Write(agyELF); err != nil {
		t.Fatal(err)
	}
	if cwInit.Written() != int64(len(agyELF)) {
		t.Fatalf("Written() = %d, want %d", cwInit.Written(), len(agyELF))
	}
	agyInfo, err := cwInit.Commit("2.1.0\nextra-line")
	if err != nil {
		t.Fatalf("Commit(antigravity): %v", err)
	}
	if agyInfo.BinName != "agy" || agyInfo.Version != "2.1.0" || agyInfo.SizeBytes != int64(len(agyELF)) || agyInfo.UpdatedAt != "2026-06-15T10:30:00Z" {
		t.Fatalf("unexpected agyInfo: %+v", agyInfo)
	}

	ocInfo, err := installAgentBinaryFromReader(agentsDir, "opencode", "1.4.2", bytes.NewReader(ocELF))
	if err != nil {
		t.Fatalf("installAgentBinaryFromReader(opencode): %v", err)
	}
	if ocInfo.BinName != "opencode" || ocInfo.Version != "1.4.2" {
		t.Fatalf("unexpected ocInfo: %+v", ocInfo)
	}

	// Update existing binary in place via copy-backup + atomic Rename (keeping st_nlink == 1).
	ocELF2 := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("P"), 180)...)
	if _, err := installAgentBinaryFromReader(agentsDir, "opencode", "1.5.0", bytes.NewReader(ocELF2)); err != nil {
		t.Fatalf("overwrite installAgentBinaryFromReader(opencode): %v", err)
	}

	cached, err := InspectAgentsDir(agentsDir)
	if err != nil || len(cached) != 2 || cached[0].Agent != "antigravity" || cached[1].Agent != "opencode" || cached[1].Version != "1.5.0" {
		t.Fatalf("InspectAgentsDir = (%+v, %v)", cached, err)
	}

	// Overflow test without allocating 1 GiB.
	cwOverflow, err := NewAgentBinaryCaptureWriter(agentsDir, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	cwOverflow.written = maxAgentBinaryBytes - 2
	if _, err := cwOverflow.Write([]byte("1234")); err == nil {
		t.Error("expected Write error when exceeding maxAgentBinaryBytes")
	}
	if _, err := cwOverflow.Commit("9.9.9"); err == nil {
		t.Error("expected Commit error after overflow")
	}

	// Version sanitization: control chars stripped, >128 truncated, empty -> unknown.
	if got := sanitizeSingleLineVersion("  \x07\x7f  \nsecond"); got != "unknown" {
		t.Errorf("sanitizeSingleLineVersion(empty) = %q, want unknown", got)
	}
	if got := sanitizeSingleLineVersion(strings.Repeat("v", 200)); len(got) != 128 {
		t.Errorf("sanitizeSingleLineVersion(200) len = %d, want 128", len(got))
	}

	// Reject non-ELF binary streams and undersized streams without corrupting existing cache.
	if _, err := installAgentBinaryFromReader(agentsDir, "antigravity", "bad", bytes.NewReader(bytes.Repeat([]byte("X"), 128))); err == nil {
		t.Fatal("expected non-ELF binary stream to be rejected")
	}
	if _, err := installAgentBinaryFromReader(agentsDir, "antigravity", "tiny", bytes.NewReader([]byte{0x7f, 'E', 'L', 'F'})); err == nil {
		t.Fatal("expected undersized ELF stream to be rejected")
	}
	if afterBad, err := InspectAgentsDir(agentsDir); err != nil || len(afterBad) != 2 || afterBad[0].Version != "2.1.0" {
		t.Fatalf("failed install corrupted cache: (%+v, %v)", afterBad, err)
	}

	// Tampering with cached binary bytes must fail SHA-256 verification.
	agyPath := filepath.Join(agentsDir, "bin", "agy")
	tampered := append([]byte{}, agyELF...)
	tampered[len(tampered)-1] = 'Z'
	if err := os.WriteFile(agyPath, tampered, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(agentsDir); err == nil {
		t.Fatal("expected InspectAgentsDir to reject SHA-256 mismatch")
	}
	if err := os.WriteFile(agyPath, agyELF, 0o755); err != nil {
		t.Fatal(err)
	}

	// Hardlinked binary must fail closed (st_nlink != 1).
	hardlinkOutside := filepath.Join(base, "outside-link")
	if err := os.Link(agyPath, hardlinkOutside); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(agentsDir); err == nil {
		t.Fatal("expected InspectAgentsDir to reject hardlinked binary")
	}
	if err := os.Remove(hardlinkOutside); err != nil {
		t.Fatal(err)
	}

	// Unexpected file or symlink inside agentsDir/bin must fail closed.
	extraPath := filepath.Join(agentsDir, "bin", "evil")
	if err := os.WriteFile(extraPath, agyELF, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(agentsDir); err == nil {
		t.Fatal("expected InspectAgentsDir to reject unexpected binary name")
	}
	if err := os.Remove(extraPath); err != nil {
		t.Fatal(err)
	}

	symPath := filepath.Join(agentsDir, "evil-sym")
	if err := os.Symlink("/etc/passwd", symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(agentsDir); err == nil {
		t.Fatal("expected InspectAgentsDir to reject symlink in agentsDir")
	}
	if err := os.Remove(symPath); err != nil {
		t.Fatal(err)
	}

	// RemoveCachedAgent(opencode) fails closed if manifest.json is corrupt, while target=="all" succeeds.
	mFile := filepath.Join(agentsDir, "manifest.json")
	origManifest, err := os.ReadFile(mFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mFile, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveCachedAgent(agentsDir, "opencode"); err == nil {
		t.Fatal("expected RemoveCachedAgent(opencode) to fail on corrupt manifest.json instead of orphaning antigravity")
	}
	if err := os.WriteFile(mFile, origManifest, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := RemoveCachedAgent(agentsDir, "antigravity"); err != nil {
		t.Fatalf("RemoveCachedAgent(antigravity): %v", err)
	}
	rem, err := InspectAgentsDir(agentsDir)
	if err != nil || len(rem) != 1 || rem[0].Agent != "opencode" {
		t.Fatalf("InspectAgentsDir after single remove = (%+v, %v)", rem, err)
	}
	if err := RemoveCachedAgent(agentsDir, "all"); err != nil {
		t.Fatalf("RemoveCachedAgent(all): %v", err)
	}
	empty, err := InspectAgentsDir(agentsDir)
	if err != nil || len(empty) != 0 {
		t.Fatalf("InspectAgentsDir after remove all = (%+v, %v)", empty, err)
	}
	if err := RemoveCachedAgent(agentsDir, "bad-target"); err == nil {
		t.Error("expected RemoveCachedAgent error for unsupported target")
	}

	// Verify BuildAgentUpdateScript (pipefail + proto-redir).
	upAgy, catAgy, _, err := BuildAgentUpdateScript("antigravity", "", "")
	if err != nil || !strings.Contains(upAgy, "set -o pipefail") || !strings.Contains(upAgy, "--proto-redir") || !strings.Contains(upAgy, "=https") || !strings.Contains(upAgy, "--tlsv1.2") || catAgy == "" {
		t.Errorf("BuildAgentUpdateScript(antigravity) = (%q, %q, %v)", upAgy, catAgy, err)
	}
	upOC, catOC, _, err := BuildAgentUpdateScript("opencode", "latest", "")
	if err != nil || !strings.Contains(upOC, "'opencode-ai@latest'") || catOC == "" {
		t.Errorf("BuildAgentUpdateScript(opencode) = (%q, %q, %v)", upOC, catOC, err)
	}
	if _, _, _, err := BuildAgentUpdateScript("unknown", "", ""); err == nil {
		t.Error("expected BuildAgentUpdateScript error for unsupported agent")
	}

	customURL := "https://example.com/custom agy $(id).sh"
	upCustom, _, _, err := BuildAgentUpdateScript("antigravity", "", customURL)
	if err != nil {
		t.Fatalf("BuildAgentUpdateScript: %v", err)
	}
	wantEscaped := strings.TrimPrefix(strings.TrimSuffix(msb.ShellQuote(msb.ShellQuote(customURL)), "'"), "'")
	if !strings.Contains(upCustom, wantEscaped) {
		t.Errorf("BuildAgentUpdateScript missing quoted agyURL: %s", upCustom)
	}
	cmd := exec.Command("bash", "-n")
	cmd.Stdin = strings.NewReader(upCustom)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("BuildAgentUpdateScript bash -n failed: %v, out=%s", err, out)
	}

	// Writer abort, write-after-close, and double-commit checks.
	abortDir := filepath.Join(t.TempDir(), "agents-abort")
	cw, err := NewAgentBinaryCaptureWriter(abortDir, "opencode")
	if err != nil {
		t.Fatalf("NewAgentBinaryCaptureWriter: %v", err)
	}
	cw.Abort()
	if _, err := cw.Write([]byte("x")); err == nil {
		t.Error("expected Write after Abort to fail")
	}
	if _, err := cw.Commit("1.0.0"); err == nil {
		t.Error("expected Commit after Abort to fail")
	}

	// Rollback checks:
	rollbackDir := filepath.Join(t.TempDir(), "agents-rollback")
	origELF := append(bytes.Repeat([]byte{0x7f, 'E', 'L', 'F'}, 1), bytes.Repeat([]byte{0xaa}, 1024)...)
	newELF := append(bytes.Repeat([]byte{0x7f, 'E', 'L', 'F'}, 1), bytes.Repeat([]byte{0xbb}, 1024)...)
	if _, err := installAgentBinaryFromReader(rollbackDir, "opencode", "1.0.0", bytes.NewReader(origELF)); err != nil {
		t.Fatalf("initial install: %v", err)
	}
	binDst := filepath.Join(rollbackDir, "bin", "opencode")

	// Block manifest.json by replacing it with a directory.
	mPath := filepath.Join(rollbackDir, "manifest.json")
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(mPath, 0o700); err != nil {
		t.Fatal(err)
	}

	cw2, err := NewAgentBinaryCaptureWriter(rollbackDir, "opencode")
	if err != nil {
		t.Fatalf("NewAgentBinaryCaptureWriter: %v", err)
	}
	if _, err := cw2.Write(newELF); err != nil {
		t.Fatal(err)
	}
	if _, err := cw2.Commit("2.0.0"); err == nil {
		t.Error("expected Commit to fail when manifest save fails")
	}
	restored, err := os.ReadFile(binDst)
	if err != nil || !bytes.Equal(restored, origELF) {
		t.Fatalf("expected original binary restored on rollback: err=%v, match=%v", err, bytes.Equal(restored, origELF))
	}

	cw3, err := NewAgentBinaryCaptureWriter(rollbackDir, "antigravity")
	if err != nil {
		t.Fatalf("NewAgentBinaryCaptureWriter(antigravity): %v", err)
	}
	if _, err := cw3.Write(newELF); err != nil {
		t.Fatal(err)
	}
	if _, err := cw3.Commit("2.0.0"); err == nil {
		t.Error("expected Commit to fail when manifest save fails")
	}
	agyDst := filepath.Join(rollbackDir, "bin", "agy")
	if _, err := os.Lstat(agyDst); !os.IsNotExist(err) {
		t.Errorf("expected newly created binary removed on rollback, got err=%v", err)
	}

	// syncParentDir failure must also roll back both replaced and newly created binaries.
	syncFailDir := filepath.Join(t.TempDir(), "agents-sync-rollback")
	if _, err := installAgentBinaryFromReader(syncFailDir, "opencode", "1.0.0", bytes.NewReader(origELF)); err != nil {
		t.Fatalf("initial sync-rollback install: %v", err)
	}
	cwSyncExisting, err := NewAgentBinaryCaptureWriter(syncFailDir, "opencode")
	if err != nil {
		t.Fatalf("NewAgentBinaryCaptureWriter(sync existing): %v", err)
	}
	cwSyncExisting.syncDir = func(string) error { return errors.New("injected sync failure") }
	if _, err := cwSyncExisting.Write(newELF); err != nil {
		t.Fatal(err)
	}
	if _, err := cwSyncExisting.Commit("2.0.0"); err == nil || !strings.Contains(err.Error(), "injected sync failure") {
		t.Fatalf("expected Commit to fail on syncParentDir error, got %v", err)
	}
	restoredSync, err := os.ReadFile(filepath.Join(syncFailDir, "bin", "opencode"))
	if err != nil || !bytes.Equal(restoredSync, origELF) {
		t.Fatalf("expected original binary restored on syncParentDir failure: err=%v, match=%v", err, bytes.Equal(restoredSync, origELF))
	}

	cwSyncNew, err := NewAgentBinaryCaptureWriter(syncFailDir, "antigravity")
	if err != nil {
		t.Fatalf("NewAgentBinaryCaptureWriter(sync new): %v", err)
	}
	cwSyncNew.syncDir = func(string) error { return errors.New("injected sync failure") }
	if _, err := cwSyncNew.Write(newELF); err != nil {
		t.Fatal(err)
	}
	if _, err := cwSyncNew.Commit("2.0.0"); err == nil || !strings.Contains(err.Error(), "injected sync failure") {
		t.Fatalf("expected Commit to fail on syncParentDir error for new binary, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(syncFailDir, "bin", "agy")); !os.IsNotExist(err) {
		t.Errorf("expected newly created binary removed on syncParentDir failure, got err=%v", err)
	}

	// Concurrent updates across goroutines serialize cleanly via .agents.lock without corrupting manifest.json.
	concDir := filepath.Join(t.TempDir(), "conc-data", "agents")
	var wg sync.WaitGroup
	concErrs := make(chan error, 6)
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ag := "opencode"
			if idx%2 == 0 {
				ag = "antigravity"
			}
			payload := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{byte('a' + idx)}, 96)...)
			if _, cErr := installAgentBinaryFromReader(concDir, ag, "1.0."+strconv.Itoa(idx), bytes.NewReader(payload)); cErr != nil {
				concErrs <- cErr
			}
		}(i)
	}
	wg.Wait()
	close(concErrs)
	for cErr := range concErrs {
		t.Errorf("concurrent install failed: %v", cErr)
	}
	if concCached, err := InspectAgentsDir(concDir); err != nil || len(concCached) != 2 {
		t.Fatalf("InspectAgentsDir after concurrent updates = (%+v, %v)", concCached, err)
	}

	// readRegularNoFollow rejects files exceeding maxBytes.
	growFile := filepath.Join(t.TempDir(), "grow.txt")
	if err := os.WriteFile(growFile, []byte("123456"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularNoFollow(growFile, 5); err == nil || !strings.Contains(err.Error(), "exceeds 5 bytes") {
		t.Errorf("expected readRegularNoFollow size error, got %v", err)
	}
}

func TestDefaultEnvRuleAndEnsureIdempotent(t *testing.T) {
	// 1. Verify AGBOX_ENV_RULES.md matches defaultEnvRuleMarkdown verbatim (trimmed).
	rootContent, err := os.ReadFile("../../AGBOX_ENV_RULES.md")
	if err != nil {
		t.Fatalf("read root AGBOX_ENV_RULES.md: %v", err)
	}
	if strings.TrimSpace(string(rootContent)) != strings.TrimSpace(defaultEnvRuleMarkdown) {
		t.Fatalf("AGBOX_ENV_RULES.md and defaultEnvRuleMarkdown diverged:\n--- file ---\n%s\n--- embedded ---\n%s",
			strings.TrimSpace(string(rootContent)), strings.TrimSpace(defaultEnvRuleMarkdown))
	}
	if !strings.Contains(defaultEnvRuleMarkdown, "rejects direct file creation (`EROFS`)") {
		t.Fatalf("expected defaultEnvRuleMarkdown to document EROFS on /workspace root: %s", defaultEnvRuleMarkdown)
	}

	// 2. Fresh directory: EnsureDefaultEnvRule creates AGBOX_ENV_RULES.md with mode 0644.
	rulesDir := filepath.Join(t.TempDir(), "rules")
	created, err := EnsureDefaultEnvRule(rulesDir)
	if err != nil {
		t.Fatalf("EnsureDefaultEnvRule failed: %v", err)
	}
	if !created {
		t.Fatal("expected created == true on initial install")
	}
	rulePath := filepath.Join(rulesDir, DefaultEnvRuleName+".md")
	info, err := os.Lstat(rulePath)
	if err != nil {
		t.Fatalf("stat installed rule: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("expected permissions 0644, got %v", info.Mode().Perm())
	}
	names, err := InspectRulesDir(rulesDir)
	if err != nil {
		t.Fatalf("InspectRulesDir failed: %v", err)
	}
	if !slices.Equal(names, []string{DefaultEnvRuleName}) {
		t.Fatalf("expected [%s], got %v", DefaultEnvRuleName, names)
	}

	stageDir := filepath.Join(t.TempDir(), "staged")
	stageCmd := exec.Command("/bin/sh", "-c", buildGuestRulesStageScript(rulesDir, stageDir))
	if out, sErr := stageCmd.CombinedOutput(); sErr != nil {
		t.Fatalf("buildGuestRulesStageScript failed: %v (%s)", sErr, string(out))
	}
	staged, err := os.ReadFile(filepath.Join(stageDir, "AGENTS.md"))
	if err != nil {
		t.Fatalf("read staged AGENTS.md: %v", err)
	}
	if !strings.Contains(string(staged), "Operating Inside an agbox Sandbox") {
		t.Fatalf("staged AGENTS.md missing default rule text: %s", string(staged))
	}

	// 3. Second call returns created == false and preserves custom edits.
	customText := "# Custom Rules Content\n"
	if err := os.WriteFile(rulePath, []byte(customText), 0o644); err != nil {
		t.Fatalf("write custom edits: %v", err)
	}
	createdSecond, err := EnsureDefaultEnvRule(rulesDir)
	if err != nil {
		t.Fatalf("second EnsureDefaultEnvRule failed: %v", err)
	}
	if createdSecond {
		t.Fatal("expected created == false on existing rule")
	}
	contentAfter, err := os.ReadFile(rulePath)
	if err != nil {
		t.Fatalf("read rule after second call: %v", err)
	}
	if string(contentAfter) != customText {
		t.Fatalf("expected custom edits preserved, got: %s", string(contentAfter))
	}

	// 4. Failure cases: empty dir, ':', ',', control char, symlink dir, symlink entry.
	for _, badDir := range []string{"", "/tmp/bad:dir", "/tmp/bad,dir", "/tmp/bad\ndir"} {
		if _, err := EnsureDefaultEnvRule(badDir); err == nil {
			t.Errorf("expected error for invalid rulesDir %q", badDir)
		}
	}

	realRulesDir := filepath.Join(t.TempDir(), "real-rules")
	if err := os.MkdirAll(realRulesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symlinkRules := filepath.Join(t.TempDir(), "symlink-rules")
	if err := os.Symlink(realRulesDir, symlinkRules); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureDefaultEnvRule(symlinkRules); err == nil {
		t.Error("expected error when rulesDir is a symlink")
	}

	entryDir := filepath.Join(t.TempDir(), "entry-rules")
	if err := os.MkdirAll(entryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(outsideFile, []byte("# Outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(entryDir, "linked.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureDefaultEnvRule(entryDir); err == nil {
		t.Error("expected error when rulesDir contains a symlink entry")
	}
}

func TestNonBlockingFIFOOpensRejectImmediately(t *testing.T) {
	td := t.TempDir()
	fifoRule := filepath.Join(td, "pipe.md")
	if err := syscall.Mkfifo(fifoRule, 0o600); err != nil {
		t.Fatalf("Mkfifo(%s): %v", fifoRule, err)
	}
	fifoBin := filepath.Join(td, "agy-fifo")
	if err := syscall.Mkfifo(fifoBin, 0o600); err != nil {
		t.Fatalf("Mkfifo(%s): %v", fifoBin, err)
	}
	dstBackup := filepath.Join(td, "backup-out")
	rulesDir := filepath.Join(td, "rules")

	errCh := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := readRegularNoFollow(fifoRule, 1024); err == nil {
			errCh <- "expected readRegularNoFollow to reject FIFO"
		}
		if _, _, err := InstallRule(rulesDir, fifoRule, "pipe", false); err == nil {
			errCh <- "expected InstallRule to reject FIFO"
		}
		if _, _, err := verifyAgentBinaryFile(fifoBin); err == nil {
			errCh <- "expected verifyAgentBinaryFile to reject FIFO"
		}
		if err := copyBinaryForBackup(fifoBin, dstBackup); err == nil {
			errCh <- "expected copyBinaryForBackup to reject FIFO"
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("O_RDONLY open blocked on FIFO without writer")
	}
	close(errCh)
	for msg := range errCh {
		t.Error(msg)
	}
}

func TestAuthCaptureSymlinkedParentsAndSaveAuthMissingRequired(t *testing.T) {
	victim := t.TempDir()

	// Symlinked guestHome must fail closed with stderr message.
	symHome := filepath.Join(t.TempDir(), "sym-home")
	if err := os.Symlink(victim, symHome); err != nil {
		t.Fatal(err)
	}
	for _, agent := range []string{"antigravity", "opencode"} {
		script, err := buildAuthCaptureScriptForHome(agent, symHome)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/bin/sh", "-c", script)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err == nil {
			t.Errorf("buildAuthCaptureScriptForHome(%s) accepted symlinked guestHome", agent)
		}
		if !strings.Contains(errBuf.String(), "rejects symlinked guest home") {
			t.Errorf("expected symlinked guest home error on stderr for %s, got %q", agent, errBuf.String())
		}
	}

	// Symlinked parent directories for antigravity (.gemini, .gemini/antigravity-cli) and opencode (.local, .local/share, .local/share/opencode).
	parentCases := []struct {
		agent    string
		mkDirs   []string
		linkPath []string
	}{
		{agent: "antigravity", linkPath: []string{".gemini"}},
		{agent: "antigravity", mkDirs: []string{".gemini"}, linkPath: []string{".gemini", "antigravity-cli"}},
		{agent: "opencode", linkPath: []string{".local"}},
		{agent: "opencode", mkDirs: []string{".local"}, linkPath: []string{".local", "share"}},
		{agent: "opencode", mkDirs: []string{".local", "share"}, linkPath: []string{".local", "share", "opencode"}},
	}
	for _, tc := range parentCases {
		name := tc.agent + ":" + filepath.Join(tc.linkPath...)
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			if len(tc.mkDirs) > 0 {
				if err := os.MkdirAll(filepath.Join(append([]string{home}, tc.mkDirs...)...), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			linkFull := filepath.Join(append([]string{home}, tc.linkPath...)...)
			if err := os.Symlink(victim, linkFull); err != nil {
				t.Fatal(err)
			}
			script, err := buildAuthCaptureScriptForHome(tc.agent, home)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("/bin/sh", "-c", script)
			var errBuf bytes.Buffer
			cmd.Stderr = &errBuf
			if err := cmd.Run(); err == nil {
				t.Fatalf("expected capture script to reject symlinked parent %s", linkFull)
			}
			if !strings.Contains(errBuf.String(), "rejects symlinked credential directory") {
				t.Errorf("expected stderr error for symlinked parent, got %q", errBuf.String())
			}
		})
	}

	// Unreadable credential file fails closed when running as non-root.
	if os.Geteuid() != 0 {
		unreadableHome := t.TempDir()
		ocDir := filepath.Join(unreadableHome, ".local", "share", "opencode")
		if err := os.MkdirAll(ocDir, 0o700); err != nil {
			t.Fatal(err)
		}
		authPath := filepath.Join(ocDir, "auth.json")
		if err := os.WriteFile(authPath, []byte(`{"ok":true}`), 0o000); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.Chmod(authPath, 0o600); err != nil {
				t.Errorf("restore authPath permissions: %v", err)
			}
		}()
		script, err := buildAuthCaptureScriptForHome("opencode", unreadableHome)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/bin/sh", "-c", script)
		var errBuf bytes.Buffer
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err == nil {
			t.Fatal("expected capture script to fail on unreadable auth file")
		}
		if !strings.Contains(errBuf.String(), "cannot read credential file") {
			t.Errorf("expected unreadable diagnostic on stderr, got %q", errBuf.String())
		}
	}

	// SaveAuthBundle must reject a bundle missing a required file without deleting existing saved credentials.
	dataDir := filepath.Join(t.TempDir(), "data")
	initial := AuthBundle{
		Files: []AuthFile{
			{Agent: "antigravity", Name: "antigravity-oauth-token", Data: []byte("valid-token")},
			{Agent: "antigravity", Name: "installation_id", Data: []byte("id-1")},
		},
	}
	if err := SaveAuthBundle(dataDir, initial); err != nil {
		t.Fatalf("initial SaveAuthBundle: %v", err)
	}
	missingReq := AuthBundle{
		Files: []AuthFile{
			{Agent: "antigravity", Name: "installation_id", Data: []byte("id-2")},
		},
	}
	if err := SaveAuthBundle(dataDir, missingReq); err == nil || !strings.Contains(err.Error(), "missing required file") {
		t.Fatalf("expected missing required file error, got %v", err)
	}
	// Existing token and installation_id must remain untouched.
	gotTok, err := os.ReadFile(filepath.Join(dataDir, "auth", "antigravity", "antigravity-oauth-token"))
	if err != nil || string(gotTok) != "valid-token" {
		t.Fatalf("existing required token was modified or deleted: got %q, err=%v", gotTok, err)
	}
	gotID, err := os.ReadFile(filepath.Join(dataDir, "auth", "antigravity", "installation_id"))
	if err != nil || string(gotID) != "id-1" {
		t.Fatalf("existing optional file was modified: got %q, err=%v", gotID, err)
	}
}

func TestRulesStageUnclosedFrontmatterQuotedTriggersAndMountCleanup(t *testing.T) {
	base := t.TempDir()
	rulesDir := filepath.Join(base, "rules")
	stageDir := filepath.Join(base, "staged")
	if err := os.MkdirAll(rulesDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Unclosed leading "---" (Markdown horizontal rule) must preserve the entire file body in AGENTS.md.
	unclosed := "---\n# Horizontal Rule Doc\nKeep all of this text.\n"
	if err := os.WriteFile(filepath.Join(rulesDir, "horizontal.md"), []byte(unclosed), 0o644); err != nil {
		t.Fatal(err)
	}
	// Double-quoted and single-quoted modular triggers must stage into rules/, not AGENTS.md.
	doubleQuoted := "---\ntrigger: \"glob\"\nglobs: [\"*.go\"]\n---\n# Double Quoted Glob\n"
	singleQuoted := "---\ntrigger: 'manual'\ndescription: manual\n---\n# Single Quoted Manual\n"
	if err := os.WriteFile(filepath.Join(rulesDir, "dq-glob.md"), []byte(doubleQuoted), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "sq-manual.md"), []byte(singleQuoted), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("/bin/sh", "-c", buildGuestRulesStageScript(rulesDir, stageDir))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("buildGuestRulesStageScript failed: %v (%s)", err, string(out))
	}

	combined, err := os.ReadFile(filepath.Join(stageDir, "AGENTS.md"))
	if err != nil {
		t.Fatalf("read staged AGENTS.md: %v", err)
	}
	combinedStr := string(combined)
	if !strings.Contains(combinedStr, "# Horizontal Rule Doc") || !strings.Contains(combinedStr, "Keep all of this text.") {
		t.Errorf("unclosed leading --- rule body was lost: %q", combinedStr)
	}
	if strings.Contains(combinedStr, "Double Quoted Glob") || strings.Contains(combinedStr, "Single Quoted Manual") {
		t.Errorf("quoted modular rules leaked into AGENTS.md: %q", combinedStr)
	}
	for _, modFile := range []string{"dq-glob.md", "sq-manual.md"} {
		if _, err := os.Stat(filepath.Join(stageDir, "rules", modFile)); err != nil {
			t.Errorf("expected modular rule %s in staged rules/: %v", modFile, err)
		}
	}
}

func TestAgentsConcurrentInspectCommitRemoveAndHardening(t *testing.T) {
	base := t.TempDir()
	agentsDir := filepath.Join(base, "data", "agents")

	agyELF := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("A"), 128)...)
	ocELF := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("O"), 160)...)
	if _, err := installAgentBinaryFromReader(agentsDir, "antigravity", "1.0.0", bytes.NewReader(agyELF)); err != nil {
		t.Fatal(err)
	}

	// Concurrent InspectAgentsDir vs Commit and RemoveCachedAgent must serialize cleanly via .agents.lock.
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{byte('A' + idx)}, 128)...)
			if _, err := installAgentBinaryFromReader(agentsDir, "opencode", "1.0."+strconv.Itoa(idx), bytes.NewReader(payload)); err != nil {
				errCh <- err
				return
			}
			if idx%3 == 0 {
				if err := RemoveCachedAgent(agentsDir, "opencode"); err != nil {
					errCh <- err
				}
			}
		}(i)
	}
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if _, err := InspectAgentsDir(agentsDir); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent agents operation failed: %v", err)
	}

	// InspectAgentsDir rejects symlinked or FIFO .agents.lock without blocking.
	lockPath := filepath.Join(filepath.Dir(agentsDir), ".agents.lock")
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(agentsDir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected InspectAgentsDir to reject symlinked .agents.lock, got %v", err)
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}

	if err := syscall.Mkfifo(lockPath, 0o600); err != nil {
		t.Fatalf("Mkfifo(%s): %v", lockPath, err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := InspectAgentsDir(agentsDir)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "non-regular") {
			t.Errorf("expected InspectAgentsDir to reject FIFO .agents.lock, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("InspectAgentsDir blocked on FIFO .agents.lock")
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}

	// RemoveCachedAgent must reject symlinked binary and must not recreate agents/bin when absent.
	symAgentsDir := filepath.Join(t.TempDir(), "sym-data", "agents")
	if _, err := installAgentBinaryFromReader(symAgentsDir, "opencode", "1.0.0", bytes.NewReader(ocELF)); err != nil {
		t.Fatal(err)
	}
	ocBinPath := filepath.Join(symAgentsDir, "bin", "opencode")
	if err := os.Remove(ocBinPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/bin/sh", ocBinPath); err != nil {
		t.Fatal(err)
	}
	if err := RemoveCachedAgent(symAgentsDir, "opencode"); err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Errorf("expected RemoveCachedAgent to reject symlinked binary, got %v", err)
	}
	if err := os.Remove(ocBinPath); err != nil {
		t.Fatal(err)
	}

	noBinAgentsDir := filepath.Join(t.TempDir(), "nobin-data", "agents")
	if err := os.MkdirAll(noBinAgentsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveCachedAgent(noBinAgentsDir, "all"); err != nil {
		t.Fatalf("RemoveCachedAgent(all) without bin dir failed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(noBinAgentsDir, "bin")); !os.IsNotExist(err) {
		t.Errorf("RemoveCachedAgent unexpectedly created agents/bin: err=%v", err)
	}
}

func TestGuestMountScriptsSyntaxAndSymlinkGuards(t *testing.T) {
	scripts := []struct {
		name   string
		script string
	}{
		{"skills", BuildGuestSkillsMountScript()},
		{"rules_default", BuildGuestRulesMountScript()},
		{"rules_false_false_false", BuildGuestRulesMountScriptWithOptions(false, false, false)},
		{"rules_false_true_false", BuildGuestRulesMountScriptWithOptions(false, true, false)},
		{"rules_false_false_true", BuildGuestRulesMountScriptWithOptions(false, false, true)},
		{"rules_true_false_false", BuildGuestRulesMountScriptWithOptions(true, false, false)},
		{"rules_true_true_true", BuildGuestRulesMountScriptWithOptions(true, true, true)},
		{"agents", BuildGuestAgentsMountScript()},
		{"profile", BuildGuestProfileMountScript()},
	}
	for _, tc := range scripts {
		t.Run("syntax/"+tc.name, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", "-n")
			cmd.Stdin = strings.NewReader(tc.script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("/bin/sh -n failed for %s: %v (%s)", tc.name, err, string(out))
			}
		})
	}

	// Verify intermediate symlink guards fail closed in real /bin/sh execution before mutating targets.
	type guardCase struct {
		name      string
		mkDirs    []string
		linkPath  []string
		buildFunc func(home string) string
	}
	guardCases := []guardCase{
		// Skills script intermediate directories.
		{name: "skills/home", linkPath: nil, buildFunc: buildGuestSkillsMountScriptForHome},
		{name: "skills/.gemini", linkPath: []string{".gemini"}, buildFunc: buildGuestSkillsMountScriptForHome},
		{name: "skills/.gemini/config", mkDirs: []string{".gemini"}, linkPath: []string{".gemini", "config"}, buildFunc: buildGuestSkillsMountScriptForHome},
		{name: "skills/.config", linkPath: []string{".config"}, buildFunc: buildGuestSkillsMountScriptForHome},
		{name: "skills/.config/opencode", mkDirs: []string{".config"}, linkPath: []string{".config", "opencode"}, buildFunc: buildGuestSkillsMountScriptForHome},
		// Rules script intermediate directories.
		{
			name: "rules/home", linkPath: nil,
			buildFunc: func(h string) string {
				return buildGuestRulesMountScriptForHome(h, filepath.Join(h, ".agbox-rules"), filepath.Join(h, "stage"), true, true, true)
			},
		},
		{
			name: "rules/.gemini", linkPath: []string{".gemini"},
			buildFunc: func(h string) string {
				return buildGuestRulesMountScriptForHome(h, filepath.Join(h, ".agbox-rules"), filepath.Join(h, "stage"), true, true, true)
			},
		},
		{
			name: "rules/.gemini/config", mkDirs: []string{".gemini"}, linkPath: []string{".gemini", "config"},
			buildFunc: func(h string) string {
				return buildGuestRulesMountScriptForHome(h, filepath.Join(h, ".agbox-rules"), filepath.Join(h, "stage"), true, true, true)
			},
		},
		{
			name: "rules/.config", linkPath: []string{".config"},
			buildFunc: func(h string) string {
				return buildGuestRulesMountScriptForHome(h, filepath.Join(h, ".agbox-rules"), filepath.Join(h, "stage"), true, true, true)
			},
		},
		{
			name: "rules/.config/opencode", mkDirs: []string{".config"}, linkPath: []string{".config", "opencode"},
			buildFunc: func(h string) string {
				return buildGuestRulesMountScriptForHome(h, filepath.Join(h, ".agbox-rules"), filepath.Join(h, "stage"), true, true, true)
			},
		},
		{
			name: "rules/.agbox-remote", linkPath: []string{".agbox-remote"},
			buildFunc: func(h string) string {
				return buildGuestRulesMountScriptForHome(h, filepath.Join(h, ".agbox-rules"), filepath.Join(h, "stage"), false, true, false)
			},
		},
		{
			name: "rules/.agbox-proxy", linkPath: []string{".agbox-proxy"},
			buildFunc: func(h string) string {
				return buildGuestRulesMountScriptForHome(h, filepath.Join(h, ".agbox-rules"), filepath.Join(h, "stage"), false, false, true)
			},
		},
		// Profile script intermediate directories.
		{name: "profile/home", linkPath: nil, buildFunc: buildGuestProfileMountScriptForHome},
		{name: "profile/.gemini", linkPath: []string{".gemini"}, buildFunc: buildGuestProfileMountScriptForHome},
		{name: "profile/.gemini/config", mkDirs: []string{".gemini"}, linkPath: []string{".gemini", "config"}, buildFunc: buildGuestProfileMountScriptForHome},
		{name: "profile/.local", linkPath: []string{".local"}, buildFunc: buildGuestProfileMountScriptForHome},
		{name: "profile/.local/share", mkDirs: []string{".local"}, linkPath: []string{".local", "share"}, buildFunc: buildGuestProfileMountScriptForHome},
		{name: "profile/.local/state", mkDirs: []string{".local"}, linkPath: []string{".local", "state"}, buildFunc: buildGuestProfileMountScriptForHome},
		// Agents script intermediate directories.
		{
			name: "agents/.local", linkPath: []string{".local"},
			buildFunc: func(h string) string {
				return buildGuestAgentsMountScriptForHome(h, filepath.Join(h, ".agbox-agents"))
			},
		},
		{
			name: "agents/.local/bin", mkDirs: []string{".local"}, linkPath: []string{".local", "bin"},
			buildFunc: func(h string) string {
				return buildGuestAgentsMountScriptForHome(h, filepath.Join(h, ".agbox-agents"))
			},
		},
	}

	for _, tc := range guardCases {
		t.Run("symlink_guard/"+tc.name, func(t *testing.T) {
			victim := t.TempDir()
			var home string
			if tc.linkPath == nil {
				home = filepath.Join(t.TempDir(), "sym-home")
				if err := os.Symlink(victim, home); err != nil {
					t.Fatal(err)
				}
			} else {
				home = t.TempDir()
				if len(tc.mkDirs) > 0 {
					if err := os.MkdirAll(filepath.Join(append([]string{home}, tc.mkDirs...)...), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				linkFull := filepath.Join(append([]string{home}, tc.linkPath...)...)
				if err := os.Symlink(victim, linkFull); err != nil {
					t.Fatal(err)
				}
			}
			script := tc.buildFunc(home)
			cmd := exec.Command("/bin/sh", "-c", script)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected symlink guard failure for %s, script succeeded", tc.name)
			}
			if !strings.Contains(string(out), "rejects symlinked guest path") {
				t.Errorf("expected symlink rejection message for %s, got: %q", tc.name, string(out))
			}
			entries, rErr := os.ReadDir(victim)
			if rErr != nil {
				t.Fatal(rErr)
			}
			if len(entries) != 0 {
				t.Errorf("symlink target %s was mutated: %v", victim, entries)
			}
		})
	}

	// Behavioral execution of BuildGuestRulesMountScriptWithOptions(false, true) and (true, true).
	fakeBin := t.TempDir()
	for _, stub := range []string{"chown", "mount", "umount"} {
		stubPath := filepath.Join(fakeBin, stub)
		if err := os.WriteFile(stubPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pathEnv := "PATH=" + fakeBin + ":" + os.Getenv("PATH")

	t.Run("rules_options/false_true_false", func(t *testing.T) {
		home := t.TempDir()
		remoteDir := filepath.Join(home, ".agbox-remote")
		if err := os.MkdirAll(remoteDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(remoteDir, "INSTRUCTIONS.md"), []byte("# Remote Instructions\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		stageDir := filepath.Join(t.TempDir(), "stage")
		script := buildGuestRulesMountScriptForHome(home, filepath.Join(home, ".agbox-rules"), stageDir, false, true, false)
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Env = append(os.Environ(), pathEnv)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("rules(false, true, false) failed: %v (%s)", err, string(out))
		}
		staged, err := os.ReadFile(filepath.Join(stageDir, "AGENTS.md"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(staged)) != "# Remote Instructions" {
			t.Errorf("staged AGENTS.md = %q, want remote instructions", string(staged))
		}
	})

	t.Run("rules_options/false_false_true", func(t *testing.T) {
		home := t.TempDir()
		proxyDir := filepath.Join(home, ".agbox-proxy")
		if err := os.MkdirAll(proxyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proxyDir, "INSTRUCTIONS.md"), []byte("# Proxy Instructions\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		stageDir := filepath.Join(t.TempDir(), "stage")
		script := buildGuestRulesMountScriptForHome(home, filepath.Join(home, ".agbox-rules"), stageDir, false, false, true)
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Env = append(os.Environ(), pathEnv)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("rules(false, false, true) failed: %v (%s)", err, string(out))
		}
		staged, err := os.ReadFile(filepath.Join(stageDir, "AGENTS.md"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(staged)) != "# Proxy Instructions" {
			t.Errorf("staged AGENTS.md = %q, want proxy instructions", string(staged))
		}
	})

	t.Run("rules_options/true_true_true", func(t *testing.T) {
		home := t.TempDir()
		rulesSrc := filepath.Join(home, ".agbox-rules")
		remoteDir := filepath.Join(home, ".agbox-remote")
		proxyDir := filepath.Join(home, ".agbox-proxy")
		if err := os.MkdirAll(rulesSrc, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(remoteDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(proxyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesSrc, "AGENTS.md"), []byte("# Base Rule\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(remoteDir, "INSTRUCTIONS.md"), []byte("# Remote Instructions\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proxyDir, "INSTRUCTIONS.md"), []byte("# Proxy Instructions\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		stageDir := filepath.Join(t.TempDir(), "stage")
		script := buildGuestRulesMountScriptForHome(home, rulesSrc, stageDir, true, true, true)
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Env = append(os.Environ(), pathEnv)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("rules(true, true, true) failed: %v (%s)", err, string(out))
		}
		staged, err := os.ReadFile(filepath.Join(stageDir, "AGENTS.md"))
		if err != nil {
			t.Fatal(err)
		}
		got := string(staged)
		if !strings.Contains(got, "# Base Rule") || !strings.Contains(got, "# Remote Instructions") || !strings.Contains(got, "# Proxy Instructions") {
			t.Errorf("staged AGENTS.md missing combined content: %q", got)
		}
		if strings.Index(got, "# Base Rule") > strings.Index(got, "# Remote Instructions") ||
			strings.Index(got, "# Remote Instructions") > strings.Index(got, "# Proxy Instructions") {
			t.Errorf("expected base rule, then remote instructions, then proxy instructions: %q", got)
		}
	})
}

func TestLoadAuthBundleErrorPaths(t *testing.T) {
	// 1. Wide permissions (0644 and 0640) fail closed with actionable chmod 600 remediation.
	for _, perm := range []os.FileMode{0o644, 0o640, 0o604} {
		dataDir := filepath.Join(t.TempDir(), "data")
		bundle := AuthBundle{
			Files: []AuthFile{{Agent: "opencode", Name: "auth.json", Data: []byte(`{"token":"abc"}`)}},
		}
		if err := SaveAuthBundle(dataDir, bundle); err != nil {
			t.Fatalf("SaveAuthBundle: %v", err)
		}
		authFile := filepath.Join(dataDir, "auth", "opencode", "auth.json")
		if err := os.Chmod(authFile, perm); err != nil {
			t.Fatal(err)
		}
		_, err := LoadAuthBundle(dataDir, []string{"opencode"})
		if err == nil {
			t.Fatalf("expected LoadAuthBundle to reject mode %04o", perm)
		}
		if !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("expected chmod 600 remediation in error for mode %04o, got: %v", perm, err)
		}
	}

	// 2. Symlinked or non-directory auth root and agent directory fail closed.
	victim := t.TempDir()
	symAuthData := filepath.Join(t.TempDir(), "sym-auth")
	if err := os.MkdirAll(symAuthData, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(symAuthData, "auth")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthBundle(symAuthData, []string{"opencode"}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected LoadAuthBundle to reject symlinked auth dir, got: %v", err)
	}

	fileAuthData := filepath.Join(t.TempDir(), "file-auth")
	if err := os.MkdirAll(fileAuthData, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fileAuthData, "auth"), []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthBundle(fileAuthData, []string{"opencode"}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("expected LoadAuthBundle to reject non-directory auth path, got: %v", err)
	}

	symAgentData := filepath.Join(t.TempDir(), "sym-agent")
	if err := os.MkdirAll(filepath.Join(symAgentData, "auth"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(symAgentData, "auth", "opencode")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthBundle(symAgentData, []string{"opencode"}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected LoadAuthBundle to reject symlinked agent dir, got: %v", err)
	}

	fileAgentData := filepath.Join(t.TempDir(), "file-agent")
	if err := os.MkdirAll(filepath.Join(fileAgentData, "auth"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fileAgentData, "auth", "opencode"), []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthBundle(fileAgentData, []string{"opencode"}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("expected LoadAuthBundle to reject non-directory agent path, got: %v", err)
	}

	// 3. Corrupt auth.json fails closed.
	corruptData := filepath.Join(t.TempDir(), "corrupt-auth")
	corruptAgentDir := filepath.Join(corruptData, "auth", "opencode")
	if err := os.MkdirAll(corruptAgentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptAgentDir, "auth.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAuthBundle(corruptData, []string{"opencode"}); err == nil || !strings.Contains(err.Error(), "JSON") {
		t.Errorf("expected LoadAuthBundle to reject corrupt auth.json, got: %v", err)
	}

	// 4. Directory containing only an optional file (missing required file) returns empty bundle.
	partialData := filepath.Join(t.TempDir(), "partial-auth")
	partialAgentDir := filepath.Join(partialData, "auth", "antigravity")
	if err := os.MkdirAll(partialAgentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partialAgentDir, "installation_id"), []byte("id-only"), 0o600); err != nil {
		t.Fatal(err)
	}
	partialBundle, err := LoadAuthBundle(partialData, []string{"antigravity"})
	if err != nil || !partialBundle.IsEmpty() {
		t.Errorf("LoadAuthBundle(missing required) = (%+v, %v), want empty bundle", partialBundle, err)
	}
}

func TestInstallSkillBoundaryAndErrorPaths(t *testing.T) {
	base := t.TempDir()
	skillsDir := filepath.Join(base, "data", "skills")
	srcRoot := filepath.Join(base, "src")

	// 1. Single file exceeding maxSkillFileBytes is rejected.
	bigFileSkill := filepath.Join(srcRoot, "big-file-skill")
	if err := os.MkdirAll(bigFileSkill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bigFileSkill, "SKILL.md"), []byte("# Big\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oversizePath := filepath.Join(bigFileSkill, "blob.bin")
	f, err := os.Create(oversizePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxSkillFileBytes + 1); err != nil {
		if cErr := f.Close(); cErr != nil {
			t.Errorf("close oversize file: %v", cErr)
		}
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallSkill(skillsDir, bigFileSkill, true); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("expected InstallSkill single-file cap error, got: %v", err)
	}

	// 2. Combined size exceeding maxSkillTotalBytes is rejected.
	bigTotalSkill := filepath.Join(srcRoot, "big-total-skill")
	if err := os.MkdirAll(bigTotalSkill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bigTotalSkill, "SKILL.md"), []byte("# Total\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chunkSize := int64(9 * 1024 * 1024)
	for i := range 4 {
		p := filepath.Join(bigTotalSkill, "part"+strconv.Itoa(i)+".bin")
		pf, cErr := os.Create(p)
		if cErr != nil {
			t.Fatal(cErr)
		}
		if tErr := pf.Truncate(chunkSize); tErr != nil {
			if clErr := pf.Close(); clErr != nil {
				t.Errorf("close part file: %v", clErr)
			}
			t.Fatal(tErr)
		}
		if clErr := pf.Close(); clErr != nil {
			t.Fatal(clErr)
		}
	}
	if _, err := InstallSkill(skillsDir, bigTotalSkill, true); err == nil || !strings.Contains(err.Error(), "total bytes") {
		t.Errorf("expected InstallSkill total-bytes cap error, got: %v", err)
	}

	// 3. FIFO in skill source fails without blocking.
	fifoSkill := filepath.Join(srcRoot, "fifo-skill")
	if err := os.MkdirAll(fifoSkill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fifoSkill, "SKILL.md"), []byte("# FIFO\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoSkill, "named-pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifoDone := make(chan error, 1)
	go func() {
		_, iErr := InstallSkill(skillsDir, fifoSkill, true)
		fifoDone <- iErr
	}()
	select {
	case iErr := <-fifoDone:
		if iErr == nil || !strings.Contains(iErr.Error(), "non-regular") {
			t.Errorf("expected InstallSkill FIFO rejection, got: %v", iErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("InstallSkill blocked on FIFO in source")
	}

	// 4. Symlinked destination directory fails even with force=true.
	validSkill := filepath.Join(srcRoot, "sym-dst-skill")
	if err := os.MkdirAll(validSkill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(validSkill, "SKILL.md"), []byte("# Valid\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(skillsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(skillsDir, "sym-dst-skill")); err != nil {
		t.Fatal(err)
	}
	for _, force := range []bool{false, true} {
		if _, err := InstallSkill(skillsDir, validSkill, force); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("expected InstallSkill(force=%v) to reject symlinked dstDir, got: %v", force, err)
		}
	}
}

func TestAgentsDirErrorPathsAndFirstUpdateLock(t *testing.T) {
	// 1. EnsureAgentsDir creates .agents.lock (0600) so InspectAgentsDir takes LOCK_SH from the first update.
	lockBase := filepath.Join(t.TempDir(), "data")
	lockAgentsDir := filepath.Join(lockBase, "agents")
	if err := EnsureAgentsDir(lockAgentsDir); err != nil {
		t.Fatalf("EnsureAgentsDir: %v", err)
	}
	lockPath := filepath.Join(lockBase, ".agents.lock")
	lockInfo, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatalf("expected EnsureAgentsDir to create .agents.lock: %v", err)
	}
	if lockInfo.Mode().Perm() != 0o600 {
		t.Fatalf(".agents.lock mode = %04o, want 0600", lockInfo.Mode().Perm())
	}

	// Hold an exclusive lock and verify InspectAgentsDir blocks until the writer releases it.
	exLock, err := lockAgentsCache(lockAgentsDir)
	if err != nil {
		t.Fatalf("lockAgentsCache: %v", err)
	}
	inspectDone := make(chan error, 1)
	go func() {
		_, iErr := InspectAgentsDir(lockAgentsDir)
		inspectDone <- iErr
	}()
	select {
	case iErr := <-inspectDone:
		t.Fatalf("InspectAgentsDir returned while exclusive lock was held (err=%v)", iErr)
	case <-time.After(100 * time.Millisecond):
	}
	unlockAgentsCache(exLock)
	select {
	case iErr := <-inspectDone:
		if iErr != nil {
			t.Fatalf("InspectAgentsDir after unlock failed: %v", iErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("InspectAgentsDir did not resume after exclusive lock release")
	}

	// 2. copyBinaryForBackupWithLimit rejects source exceeding maxBytes.
	backupDir := t.TempDir()
	srcBin := filepath.Join(backupDir, "src.bin")
	if err := os.WriteFile(srcBin, bytes.Repeat([]byte("A"), 32), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyBinaryForBackupWithLimit(srcBin, filepath.Join(backupDir, "dst.bin"), 16); err == nil || !strings.Contains(err.Error(), "exceeds 16 bytes") {
		t.Errorf("expected copyBinaryForBackupWithLimit size cap error, got: %v", err)
	}

	// 3. InspectAgentsDir error paths.
	symAgents := filepath.Join(t.TempDir(), "sym-agents")
	if err := os.Symlink(t.TempDir(), symAgents); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(symAgents); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("expected InspectAgentsDir symlink error, got: %v", err)
	}

	fileAgents := filepath.Join(t.TempDir(), "file-agents")
	if err := os.WriteFile(fileAgents, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(fileAgents); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("expected InspectAgentsDir non-dir error, got: %v", err)
	}

	// Non-directory bin entry.
	badBinDir := filepath.Join(t.TempDir(), "bad-bin", "agents")
	if err := os.MkdirAll(badBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badBinDir, "bin"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(badBinDir); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("expected InspectAgentsDir non-dir bin error, got: %v", err)
	}

	// Corrupt manifest, non-regular manifest, missing binary for manifest entry, and metadata mismatch.
	checkDir := filepath.Join(t.TempDir(), "check-data", "agents")
	validELF := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("Z"), 128)...)
	if _, err := installAgentBinaryFromReader(checkDir, "opencode", "1.0.0", bytes.NewReader(validELF)); err != nil {
		t.Fatal(err)
	}
	mPath := filepath.Join(checkDir, "manifest.json")
	origManifest, err := os.ReadFile(mPath)
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt manifest JSON.
	if err := os.WriteFile(mPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(checkDir); err == nil || !strings.Contains(err.Error(), "parse agents manifest") {
		t.Errorf("expected InspectAgentsDir corrupt manifest error, got: %v", err)
	}

	// Metadata mismatch (wrong BinName).
	if err := os.WriteFile(mPath, []byte(`{"agents":{"opencode":{"agent":"opencode","bin_name":"agy","sha256":"00","size_bytes":132}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(checkDir); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("expected InspectAgentsDir metadata mismatch error, got: %v", err)
	}

	// Missing binary listed in manifest.
	if err := os.WriteFile(mPath, origManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	ocBin := filepath.Join(checkDir, "bin", "opencode")
	if err := os.Remove(ocBin); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(checkDir); err == nil || !strings.Contains(err.Error(), "missing from") {
		t.Errorf("expected InspectAgentsDir missing binary error, got: %v", err)
	}

	// Binary present without manifest entry.
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ocBin, validELF, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(checkDir); err == nil || !strings.Contains(err.Error(), "missing from manifest.json") {
		t.Errorf("expected InspectAgentsDir missing manifest entry error, got: %v", err)
	}

	// Non-regular manifest (directory).
	if err := os.Mkdir(mPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectAgentsDir(checkDir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("expected InspectAgentsDir non-regular manifest error, got: %v", err)
	}
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}

	// 4. RemoveCachedAgent with corrupt manifest and target == "all" succeeds and removes binaries and manifest.
	corruptRemoveDir := filepath.Join(t.TempDir(), "corrupt-rm", "agents")
	if _, err := installAgentBinaryFromReader(corruptRemoveDir, "opencode", "1.0.0", bytes.NewReader(validELF)); err != nil {
		t.Fatal(err)
	}
	if _, err := installAgentBinaryFromReader(corruptRemoveDir, "antigravity", "2.0.0", bytes.NewReader(validELF)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptRemoveDir, "manifest.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveCachedAgent(corruptRemoveDir, "all"); err != nil {
		t.Fatalf("RemoveCachedAgent(all) with corrupt manifest failed: %v", err)
	}
	remaining, err := InspectAgentsDir(corruptRemoveDir)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("InspectAgentsDir after corrupt remove all = (%+v, %v)", remaining, err)
	}
	if _, err := os.Lstat(filepath.Join(corruptRemoveDir, "manifest.json")); !os.IsNotExist(err) {
		t.Errorf("expected corrupt manifest.json deleted by RemoveCachedAgent(all), got err=%v", err)
	}
}

func TestBuildGuestAgentsMountScriptChownsLocalDir(t *testing.T) {
	script := BuildGuestAgentsMountScript()
	want := "chown 1000:1000 '/home/agent/.local' '/home/agent/.local/bin'"
	if !strings.Contains(script, want) {
		t.Errorf("BuildGuestAgentsMountScript() missing %q", want)
	}
}
