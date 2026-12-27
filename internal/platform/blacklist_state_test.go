package platform

import (
	"net/netip"
	"path/filepath"
	"testing"
)

func TestGlobalBlacklistTogglePreservesEntries(t *testing.T) {
	tmpDir := t.TempDir()
	SetBlockedIPsFilePath(filepath.Join(tmpDir, "blocked-ips.txt"))
	_, _ = LoadBlockedRegionsFile(filepath.Join(tmpDir, "blocked-regions.txt"))
	if _, err := LoadBlacklistStateFile(filepath.Join(tmpDir, "blacklist-state.json")); err != nil {
		t.Fatalf("LoadBlacklistStateFile: %v", err)
	}
	t.Cleanup(func() {
		_ = SetGlobalBlacklistEnabled(true)
		_ = ClearBlockedIPs()
		_, _ = ReplaceBlockedRegions(nil)
		SetBlockedIPsFilePath("")
		_, _ = LoadBlockedRegionsFile("")
		_, _ = LoadBlacklistStateFile("")
	})

	ip := netip.MustParseAddr("198.51.100.25")
	if _, err := ReplaceBlockedIPs([]string{ip.String()}); err != nil {
		t.Fatalf("ReplaceBlockedIPs: %v", err)
	}
	if _, err := ReplaceBlockedRegions([]string{"IR"}); err != nil {
		t.Fatalf("ReplaceBlockedRegions: %v", err)
	}

	if !IsEgressIPBlocked(ip) || !IsRegionBlocked("ir") {
		t.Fatalf("expected IP and region to be blocked when enabled")
	}

	// Disable globally: enforcement stops, but entries stay intact.
	if err := SetGlobalBlacklistEnabled(false); err != nil {
		t.Fatalf("SetGlobalBlacklistEnabled(false): %v", err)
	}
	if IsEgressIPBlocked(ip) || IsRegionBlocked("ir") {
		t.Fatalf("expected IP and region not to be blocked while temporarily bypassed")
	}
	if len(ListBlockedIPs()) != 1 || len(ListBlockedRegions()) != 1 {
		t.Fatalf("expected stored blacklist entries to be preserved")
	}

	// Reload from disk keeps disabled state.
	enabled, err := LoadBlacklistStateFile(filepath.Join(tmpDir, "blacklist-state.json"))
	if err != nil || enabled {
		t.Fatalf("reload disabled state: enabled=%v err=%v", enabled, err)
	}

	// Re-enable: enforcement resumes immediately with preserved entries.
	if err := SetGlobalBlacklistEnabled(true); err != nil {
		t.Fatalf("SetGlobalBlacklistEnabled(true): %v", err)
	}
	if !IsEgressIPBlocked(ip) || !IsRegionBlocked("ir") {
		t.Fatalf("expected IP and region to be blocked again after re-enabling")
	}
}
