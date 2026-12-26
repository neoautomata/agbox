package pathsec

import (
	"path/filepath"
	"strings"
)

var safeEnvTemplates = map[string]bool{
	".env.example":  true,
	".env.sample":   true,
	".env.template": true,
	".env.dist":     true,
	".env.defaults": true,
}

var exactSensitiveFiles = map[string]bool{
	".env":              true,
	".npmrc":            true,
	".pypirc":           true,
	".netrc":            true,
	".pgpass":           true,
	".my.cnf":           true,
	".htpasswd":         true,
	".vault-token":      true,
	".git-credentials":  true,
	"id_rsa":            true,
	"id_ed25519":        true,
	"id_ecdsa":          true,
	"id_dsa":            true,
	"credentials.json":  true,
	"secrets.yaml":      true,
	"secrets.yml":       true,
	"secrets.json":      true,
	"terraform.tfstate": true,
}

var sensitiveExtensions = []string{
	".pem",
	".key",
	".p12",
	".pfx",
	".jks",
}

// IsSensitiveProjectFile reports whether a directory entry basename inside a
// shared project directory matches a sensitive credential, key, or state file.
// Matching is case-insensitive and allows common template filenames such as .env.example.
func IsSensitiveProjectFile(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	base := strings.ToLower(filepath.Base(name))
	if safeEnvTemplates[base] {
		return false
	}
	if exactSensitiveFiles[base] {
		return true
	}
	if strings.HasPrefix(base, ".env.") {
		return true
	}
	if strings.HasPrefix(base, "terraform.tfstate.") {
		return true
	}
	if strings.HasSuffix(base, ".tfvars") {
		return true
	}
	if strings.HasPrefix(base, "service-account") && strings.HasSuffix(base, ".json") {
		return true
	}
	for _, ext := range sensitiveExtensions {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}
