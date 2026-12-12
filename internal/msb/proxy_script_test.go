package msb

import (
	"strings"
	"testing"
)

func TestBuildGuestProxySetupScriptDefault(t *testing.T) {
	script := BuildGuestProxySetupScript(false)

	wantSubstrings := []string{
		"set -eu",
		"install -m 0644 /home/agent/.agbox-proxy/ca.crt /usr/local/share/ca-certificates/agbox-proxy.crt",
		"update-ca-certificates",
		"export AGBOX_PROXY_URL=http://127.0.0.1:18080",
		"export HTTP_PROXY=http://127.0.0.1:18080",
		"export HTTPS_PROXY=http://127.0.0.1:18080",
		"export http_proxy=http://127.0.0.1:18080",
		"export https_proxy=http://127.0.0.1:18080",
		"export NO_PROXY=localhost,127.0.0.1,::1",
		"export no_proxy=localhost,127.0.0.1,::1",
		"export NODE_USE_ENV_PROXY=1",
		"export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
		"export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
		"export CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
		"export GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt",
		"export CARGO_HTTP_CAINFO=/etc/ssl/certs/ca-certificates.crt",
		"export NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/agbox-proxy.crt",
		"export DENO_CERT=/usr/local/share/ca-certificates/agbox-proxy.crt",
		"export UV_NATIVE_TLS=true",
		"/etc/apt/apt.conf.d/99agbox-proxy",
		"/etc/sudoers.d/agbox-proxy",
		"chmod 0440 /etc/sudoers.d/agbox-proxy",
		"ln -sf /home/agent/.agbox-proxy/bin/agbox-proxy /usr/local/bin/agbox-proxy",
		"/dev/tcp/127.0.0.1/18080",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(script, want) {
			t.Errorf("BuildGuestProxySetupScript(false) missing %q", want)
		}
	}
}

func TestBuildGuestProxySetupScriptOptIn(t *testing.T) {
	script := BuildGuestProxySetupScript(true)

	wantSubstrings := []string{
		"export AGBOX_PROXY_URL=http://127.0.0.1:18080",
		"export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
		"export NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/agbox-proxy.crt",
		"rm -f /etc/apt/apt.conf.d/99agbox-proxy /etc/sudoers.d/agbox-proxy",
		"ln -sf /home/agent/.agbox-proxy/bin/agbox-proxy /usr/local/bin/agbox-proxy",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(script, want) {
			t.Errorf("BuildGuestProxySetupScript(true) missing %q", want)
		}
	}

	forbidSubstrings := []string{
		"export HTTP_PROXY=",
		"export HTTPS_PROXY=",
		"export http_proxy=",
		"export https_proxy=",
		"export NO_PROXY=",
		"export no_proxy=",
		"export NODE_USE_ENV_PROXY=",
		"Acquire::http::Proxy",
		"Defaults env_keep",
	}
	for _, forbid := range forbidSubstrings {
		if strings.Contains(script, forbid) {
			t.Errorf("BuildGuestProxySetupScript(true) unexpectedly contains %q", forbid)
		}
	}
}

func TestBuildGuestProxyCleanupScript(t *testing.T) {
	script := BuildGuestProxyCleanupScript()

	wantSubstrings := []string{
		"set -eu",
		"rm -f /etc/agbox-env.d/05-proxy.sh /etc/apt/apt.conf.d/99agbox-proxy /etc/sudoers.d/agbox-proxy /usr/local/bin/agbox-proxy",
		"/usr/local/share/ca-certificates/agbox-proxy.crt",
		"update-ca-certificates --fresh",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(script, want) {
			t.Errorf("BuildGuestProxyCleanupScript() missing %q", want)
		}
	}
}
