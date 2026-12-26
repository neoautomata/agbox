package pathsec

import "testing"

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
