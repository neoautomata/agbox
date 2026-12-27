package pathsec

import "strings"

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca := a[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if ca != b[i] {
			return false
		}
	}
	return true
}

func hasPrefixFoldASCII(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	return equalFoldASCII(s[:len(prefix)], prefix)
}

func hasSuffixFoldASCII(s, suffix string) bool {
	if len(s) < len(suffix) {
		return false
	}
	return equalFoldASCII(s[len(s)-len(suffix):], suffix)
}

func baseNameNoAlloc(name string) string {
	end := len(name)
	for end > 0 && name[end-1] == '/' {
		end--
	}
	if end == 0 {
		return "/"
	}
	name = name[:end]
	if idx := strings.LastIndexByte(name, '/'); idx >= 0 {
		return name[idx+1:]
	}
	return name
}

// IsSensitiveProjectFile reports whether a directory entry basename inside a
// shared project directory matches a sensitive credential, key, or state file.
// Matching is case-insensitive and allows common template filenames such as .env.example.
func IsSensitiveProjectFile(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	base := baseNameNoAlloc(name)
	if base == "" || base == "." || base == ".." || base == "/" {
		return false
	}

	// Check sensitive file extensions first using the last byte to skip non-matches quickly.
	last := base[len(base)-1] | 0x20
	switch last {
	case 'm':
		if hasSuffixFoldASCII(base, ".pem") {
			return true
		}
	case 'y':
		if hasSuffixFoldASCII(base, ".key") {
			return true
		}
	case '2':
		if hasSuffixFoldASCII(base, ".p12") {
			return true
		}
	case 'x':
		if hasSuffixFoldASCII(base, ".pfx") {
			return true
		}
	case 's':
		if hasSuffixFoldASCII(base, ".jks") || hasSuffixFoldASCII(base, ".tfvars") {
			return true
		}
	}

	// Dispatch by first byte to avoid allocations and map lookups for ordinary files.
	switch base[0] | 0x20 {
	case '.':
		if hasPrefixFoldASCII(base, ".env.") {
			return !equalFoldASCII(base, ".env.example") &&
				!equalFoldASCII(base, ".env.sample") &&
				!equalFoldASCII(base, ".env.template") &&
				!equalFoldASCII(base, ".env.dist") &&
				!equalFoldASCII(base, ".env.defaults")
		}
		return equalFoldASCII(base, ".env") ||
			equalFoldASCII(base, ".npmrc") ||
			equalFoldASCII(base, ".pypirc") ||
			equalFoldASCII(base, ".netrc") ||
			equalFoldASCII(base, ".pgpass") ||
			equalFoldASCII(base, ".my.cnf") ||
			equalFoldASCII(base, ".htpasswd") ||
			equalFoldASCII(base, ".vault-token") ||
			equalFoldASCII(base, ".git-credentials")
	case 'i':
		return equalFoldASCII(base, "id_rsa") ||
			equalFoldASCII(base, "id_ed25519") ||
			equalFoldASCII(base, "id_ecdsa") ||
			equalFoldASCII(base, "id_dsa")
	case 'c':
		return equalFoldASCII(base, "credentials.json")
	case 's':
		return equalFoldASCII(base, "secrets.yaml") ||
			equalFoldASCII(base, "secrets.yml") ||
			equalFoldASCII(base, "secrets.json") ||
			(hasPrefixFoldASCII(base, "service-account") && hasSuffixFoldASCII(base, ".json"))
	case 't':
		return equalFoldASCII(base, "terraform.tfstate") ||
			hasPrefixFoldASCII(base, "terraform.tfstate.")
	}
	return false
}
