package pathsec

import (
	"os"
	"testing"
)

func TestIsSensitiveProjectFile(t *testing.T) {
	sensitive := []string{
		".env",
		".ENV",
		".env.local",
		".env.production",
		"server.pem",
		"private.key",
		"cert.p12",
		"keystore.jks",
		"id_rsa",
		"id_ed25519",
		".npmrc",
		".pypirc",
		".netrc",
		".pgpass",
		"credentials.json",
		"service-account-prod.json",
		"secrets.yaml",
		"secrets.yml",
		"secrets.json",
		"terraform.tfstate",
		"terraform.tfstate.backup",
		"prod.tfvars",
	}
	for _, name := range sensitive {
		if !IsSensitiveProjectFile(name) {
			t.Errorf("IsSensitiveProjectFile(%q) = false, want true", name)
		}
	}

	safe := []string{
		"",
		".",
		"..",
		"README.md",
		"main.go",
		".env.example",
		".env.sample",
		".env.template",
		".env.dist",
		".env.defaults",
		"prod.tfvars.example",
		"package.json",
		"config.yaml",
	}
	for _, name := range safe {
		if IsSensitiveProjectFile(name) {
			t.Errorf("IsSensitiveProjectFile(%q) = true, want false", name)
		}
	}
}

func TestParseShareSpecSecretsModifiers(t *testing.T) {
	sp, err := parseShareSpecWithStat("/tmp/proj:rw,secrets", func(string) (os.FileInfo, error) { return nil, os.ErrNotExist })
	if err != nil {
		t.Fatalf("ParseShareSpec :rw,secrets failed: %v", err)
	}
	if !sp.ExposeSecrets || !sp.HasSecretsOpt || sp.ReadOnly {
		t.Fatalf("unexpected spec: %+v", sp)
	}

	spMask, err := parseShareSpecWithStat("/tmp/proj:mask-secrets", func(string) (os.FileInfo, error) { return nil, os.ErrNotExist })
	if err != nil {
		t.Fatalf("ParseShareSpec :mask-secrets failed: %v", err)
	}
	if spMask.ExposeSecrets || !spMask.HasSecretsOpt {
		t.Fatalf("unexpected mask-secrets spec: %+v", spMask)
	}

	for _, bad := range []string{"/tmp/proj:secrets,mask-secrets", "/tmp/proj:secrets,secrets"} {
		if _, err := parseShareSpecWithStat(bad, func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }); err == nil {
			t.Errorf("expected error for conflicting or duplicate secrets modifier %q", bad)
		}
	}
}
