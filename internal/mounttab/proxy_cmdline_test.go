package mounttab

import (
	"testing"
)

func TestIsFilterCmdlineForDirProxyDaemon(t *testing.T) {
	runDir := "/home/alice/.local/share/agbox/run/1234"
	cmdline := []byte("/usr/local/bin/agbox\x00__filter\x00-proxy\x00-mnt\x00" + runDir + "/proxy\x00-sock\x00" + runDir + "/proxy.sock\x00-policy\x00/home/alice/proxy-policy.json\x00-net-mode\x00public + proxy\x00")
	if !isFilterCmdlineForDir(cmdline, runDir, runDir, false) {
		t.Fatal("expected proxy __filter cmdline to match runDir")
	}

	// Even if -policy appears before -mnt, isFilterValueFlag must skip its value cleanly.
	cmdlineReordered := []byte("/usr/local/bin/agbox\x00__filter\x00-proxy\x00-policy\x00/home/alice/proxy-policy.json\x00-net-mode\x00proxy-only\x00-mnt\x00" + runDir + "/proxy\x00")
	if !isFilterCmdlineForDir(cmdlineReordered, runDir, runDir, false) {
		t.Fatal("expected reordered proxy __filter cmdline to match runDir")
	}
}
