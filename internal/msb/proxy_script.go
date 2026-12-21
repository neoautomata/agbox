package msb

import "strings"

// BuildGuestProxySetupScript returns a root shell script that installs the proxy CA
// certificate and writes proxy environment files. It also starts the guest
// agbox-proxy forwarder under a restart supervisor.
func BuildGuestProxySetupScript(optIn bool) string {
	var b strings.Builder
	b.WriteString("set -eu\n")
	b.WriteString("if [ ! -f /home/agent/.agbox-proxy/ca.crt ] || [ ! -x /home/agent/.agbox-proxy/bin/agbox-proxy ]; then\n")
	b.WriteString("  echo 'agbox proxy bridge mount missing' >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("install -m 0644 /home/agent/.agbox-proxy/ca.crt /usr/local/share/ca-certificates/agbox-proxy.crt\n")
	b.WriteString("if [ -f /etc/ssl/certs/ca-certificates.crt ]; then\n")
	b.WriteString("  if [ ! -f /etc/ssl/certs/ca-certificates.crt.agbox-base ]; then\n")
	b.WriteString("    cp -p /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt.agbox-base\n")
	b.WriteString("  fi\n")
	b.WriteString("  cat /etc/ssl/certs/ca-certificates.crt.agbox-base /usr/local/share/ca-certificates/agbox-proxy.crt > /etc/ssl/certs/ca-certificates.crt.tmp\n")
	b.WriteString("  chmod 0644 /etc/ssl/certs/ca-certificates.crt.tmp\n")
	b.WriteString("  mv -f /etc/ssl/certs/ca-certificates.crt.tmp /etc/ssl/certs/ca-certificates.crt\n")
	b.WriteString("else\n")
	b.WriteString("  update-ca-certificates >/dev/null 2>&1 || true\n")
	b.WriteString("fi\n")
	b.WriteString("mkdir -p /etc/agbox-env.d\n")
	b.WriteString("cat > /etc/agbox-env.d/05-proxy.sh <<'EOF'\n")
	b.WriteString("export AGBOX_PROXY_URL=http://127.0.0.1:18080\n")
	if !optIn {
		b.WriteString("export HTTP_PROXY=http://127.0.0.1:18080\n")
		b.WriteString("export HTTPS_PROXY=http://127.0.0.1:18080\n")
		b.WriteString("export http_proxy=http://127.0.0.1:18080\n")
		b.WriteString("export https_proxy=http://127.0.0.1:18080\n")
		b.WriteString("export NO_PROXY=localhost,127.0.0.1,::1\n")
		b.WriteString("export no_proxy=localhost,127.0.0.1,::1\n")
		b.WriteString("export NODE_USE_ENV_PROXY=1\n")
	}
	b.WriteString("export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\n")
	b.WriteString("export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt\n")
	b.WriteString("export CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt\n")
	b.WriteString("export GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt\n")
	b.WriteString("export CARGO_HTTP_CAINFO=/etc/ssl/certs/ca-certificates.crt\n")
	b.WriteString("export NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/agbox-proxy.crt\n")
	b.WriteString("export DENO_CERT=/usr/local/share/ca-certificates/agbox-proxy.crt\n")
	b.WriteString("export UV_NATIVE_TLS=true\n")
	b.WriteString("EOF\n")
	b.WriteString("chmod 0644 /etc/agbox-env.d/05-proxy.sh\n")
	if !optIn {
		b.WriteString("mkdir -p /etc/apt/apt.conf.d\n")
		b.WriteString("cat > /etc/apt/apt.conf.d/99agbox-proxy <<'EOF'\n")
		b.WriteString("Acquire::http::Proxy \"http://127.0.0.1:18080\";\n")
		b.WriteString("Acquire::https::Proxy \"http://127.0.0.1:18080\";\n")
		b.WriteString("EOF\n")
		b.WriteString("chmod 0644 /etc/apt/apt.conf.d/99agbox-proxy\n")
		b.WriteString("if [ -d /etc/sudoers.d ]; then\n")
		b.WriteString("  cat > /etc/sudoers.d/agbox-proxy <<'EOF'\n")
		b.WriteString("Defaults env_keep += \"AGBOX_PROXY_URL HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE GIT_SSL_CAINFO NODE_EXTRA_CA_CERTS NODE_USE_ENV_PROXY DENO_CERT CARGO_HTTP_CAINFO UV_NATIVE_TLS\"\n")
		b.WriteString("EOF\n")
		b.WriteString("  chmod 0440 /etc/sudoers.d/agbox-proxy\n")
		b.WriteString("fi\n")
	} else {
		b.WriteString("rm -f /etc/apt/apt.conf.d/99agbox-proxy /etc/sudoers.d/agbox-proxy\n")
	}
	b.WriteString("ln -sf /home/agent/.agbox-proxy/bin/agbox-proxy /usr/local/bin/agbox-proxy\n")
	// Start lightweight setsid restart loop as agent. Exit when agbox-proxy exits 0 on signal.
	b.WriteString("su -s /bin/sh agent -c 'setsid sh -c \"while [ -x /home/agent/.agbox-proxy/bin/agbox-proxy ]; do /home/agent/.agbox-proxy/bin/agbox-proxy >/dev/null 2>&1 && break; sleep 0.2; done\" </dev/null >/dev/null 2>&1 &'\n")
	// Wait up to 5 seconds for 127.0.0.1:18080 to accept TCP connections.
	b.WriteString("i=0\n")
	b.WriteString("while [ $i -lt 100 ]; do\n")
	b.WriteString("  if (exec 3<>/dev/tcp/127.0.0.1/18080) 2>/dev/null; then\n")
	b.WriteString("    exec 3>&-\n")
	b.WriteString("    exit 0\n")
	b.WriteString("  fi\n")
	b.WriteString("  sleep 0.05\n")
	b.WriteString("  i=$((i + 1))\n")
	b.WriteString("done\n")
	b.WriteString("echo 'agbox-proxy did not become ready on 127.0.0.1:18080' >&2\n")
	b.WriteString("exit 1\n")
	return b.String()
}

// BuildGuestProxyCleanupScript removes guest proxy env, apt, sudoers, and CA files
// when a persistent sandbox resumes without --proxy.
func BuildGuestProxyCleanupScript() string {
	return `set -eu
rm -f /etc/agbox-env.d/05-proxy.sh /etc/apt/apt.conf.d/99agbox-proxy /etc/sudoers.d/agbox-proxy /usr/local/bin/agbox-proxy
if [ -f /usr/local/share/ca-certificates/agbox-proxy.crt ]; then
  rm -f /usr/local/share/ca-certificates/agbox-proxy.crt
  if [ -f /etc/ssl/certs/ca-certificates.crt.agbox-base ]; then
    mv -f /etc/ssl/certs/ca-certificates.crt.agbox-base /etc/ssl/certs/ca-certificates.crt
  else
    update-ca-certificates --fresh >/dev/null 2>&1 || true
  fi
fi
`
}
