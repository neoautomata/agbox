package vcsfuse

import (
	"testing"

	"agbox/internal/config"
)

func TestFilteredNodeSensitiveFileMasking(t *testing.T) {
	slot := &shareSlot{
		hidden: buildHiddenSet(nil),
	}
	slot.setVCSPolicy(config.VCSAllow)

	node := &filteredNode{
		slot:   slot,
		hidden: slot.hidden,
	}
	dir := &filteredDir{
		slot:   slot,
		hidden: slot.hidden,
	}

	// Even when VCS is exposed (VCSAllow), sensitive project files stay masked by default.
	for _, secret := range []string{".env", ".env.local", "server.pem", "private.key", "terraform.tfstate"} {
		if !node.isHidden(secret) {
			t.Errorf("node.isHidden(%q) = false, want true when ExposeSecrets is false", secret)
		}
		if !dir.isEntryHidden(secret) {
			t.Errorf("dir.isEntryHidden(%q) = false, want true when ExposeSecrets is false", secret)
		}
	}
	// Safe template and normal files remain visible.
	for _, okName := range []string{".env.example", "README.md", "main.go"} {
		if node.isHidden(okName) {
			t.Errorf("node.isHidden(%q) = true, want false", okName)
		}
		if dir.isEntryHidden(okName) {
			t.Errorf("dir.isEntryHidden(%q) = true, want false", okName)
		}
	}

	// Enabling ExposeSecrets exposes sensitive project files.
	slot.setExposeSecrets(true)
	for _, secret := range []string{".env", "private.key", "terraform.tfstate"} {
		if node.isHidden(secret) {
			t.Errorf("node.isHidden(%q) = true, want false when ExposeSecrets is true", secret)
		}
		if dir.isEntryHidden(secret) {
			t.Errorf("dir.isEntryHidden(%q) = true, want false when ExposeSecrets is true", secret)
		}
	}
}
