package platform

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Resinat/Resin/internal/node"
)

func TestBlockedIPsLifecycleAndMatching(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "blocked-ips.txt")
	SetBlockedIPsFilePath(filePath)
	t.Cleanup(func() {
		_ = ClearBlockedIPs()
		SetBlockedIPsFilePath("")
	})

	if err := ClearBlockedIPs(); err != nil {
		t.Fatalf("ClearBlockedIPs: %v", err)
	}

	added, total, err := AddBlockedIPs([]string{
		"1.2.3.4",
		"1.2.3.4 # duplicate with comment",
		"203.0.113.5/24",
		"::ffff:5.6.7.8",
	})
	if err != nil {
		t.Fatalf("AddBlockedIPs: %v", err)
	}
	if len(added) != 3 || total != 3 {
		t.Fatalf("expected added=3 total=3, got added=%v total=%d", added, total)
	}

	if !IsEgressIPBlocked(netip.MustParseAddr("1.2.3.4")) {
		t.Fatalf("expected 1.2.3.4 to be blocked")
	}
	if !IsEgressIPBlocked(netip.MustParseAddr("203.0.113.99")) {
		t.Fatalf("expected 203.0.113.99 to match /24 prefix")
	}
	if !IsEgressIPBlocked(netip.MustParseAddr("5.6.7.8")) {
		t.Fatalf("expected unmapped IPv4 5.6.7.8 to be blocked")
	}
	if IsEgressIPBlocked(netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("expected 8.8.8.8 not to be blocked")
	}

	// Verify persistence file reload.
	if _, err := os.Stat(filePath); err != nil {
		t.Fatalf("expected persisted file %s: %v", filePath, err)
	}
	count, err := LoadBlockedIPsFile(filePath)
	if err != nil || count != 3 {
		t.Fatalf("LoadBlockedIPsFile: count=%d err=%v", count, err)
	}

	removed, err := RemoveBlockedIP("1.2.3.4")
	if err != nil || !removed {
		t.Fatalf("RemoveBlockedIP: removed=%v err=%v", removed, err)
	}
	if IsEgressIPBlocked(netip.MustParseAddr("1.2.3.4")) {
		t.Fatalf("expected 1.2.3.4 to be unblocked after removal")
	}

	// Invalid IP should fail without mutating current state.
	if _, _, err := AddBlockedIPs([]string{"not-an-ip"}); err == nil {
		t.Fatalf("expected error on invalid ip")
	}
}

func TestPlatformFixedEgressIP(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "platform-fixed-ips.json")
	if err := SetPlatformFixedIPsFilePath(filePath); err != nil {
		t.Fatalf("SetPlatformFixedIPsFilePath: %v", err)
	}
	t.Cleanup(func() {
		_ = SetPlatformFixedIPsFilePath("")
	})

	ip, err := SetPlatformFixedEgressIP("plat-1", "198.51.100.10", false)
	if err != nil || ip != "198.51.100.10" {
		t.Fatalf("SetPlatformFixedEgressIP: ip=%q err=%v", ip, err)
	}
	got, ok := GetPlatformFixedEgressIP("plat-1")
	if !ok || got != netip.MustParseAddr("198.51.100.10") {
		t.Fatalf("GetPlatformFixedEgressIP: got=%v ok=%v", got, ok)
	}

	// Reload from disk.
	if err := SetPlatformFixedIPsFilePath(filePath); err != nil {
		t.Fatalf("reload SetPlatformFixedIPsFilePath: %v", err)
	}
	got, ok = GetPlatformFixedEgressIP("plat-1")
	if !ok || got != netip.MustParseAddr("198.51.100.10") {
		t.Fatalf("after reload: got=%v ok=%v", got, ok)
	}

	// Clear fixed IP.
	if _, err := SetPlatformFixedEgressIP("plat-1", "", false); err != nil {
		t.Fatalf("clear fixed IP: %v", err)
	}
	if _, ok := GetPlatformFixedEgressIP("plat-1"); ok {
		t.Fatalf("expected fixed IP to be cleared")
	}
}

func TestBlockedRegionsAndPlatformExclusion(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "blocked-regions.txt")
	if _, err := LoadBlockedRegionsFile(filePath); err != nil {
		t.Fatalf("LoadBlockedRegionsFile: %v", err)
	}
	t.Cleanup(func() {
		_, _ = ReplaceBlockedRegions(nil)
		_, _ = LoadBlockedRegionsFile("")
	})

	total, err := ReplaceBlockedRegions([]string{"KP", "ru", "ir # Iran"})
	if err != nil || total != 3 {
		t.Fatalf("ReplaceBlockedRegions: total=%d err=%v", total, err)
	}
	if !IsRegionBlocked("kp") || !IsRegionBlocked("RU") || IsRegionBlocked("us") {
		t.Fatalf("unexpected region block checks")
	}

	p := NewPlatform("p-region", "RegionTest", nil, nil)
	hRU := makeHash(`{"id":"ru"}`)
	eRU := makeFullyRoutableEntry(hRU, "sub1")
	eRU.SetEgressIP(netip.MustParseAddr("10.0.0.1"))
	hUS := makeHash(`{"id":"us"}`)
	eUS := makeFullyRoutableEntry(hUS, "sub1")
	eUS.SetEgressIP(netip.MustParseAddr("10.0.0.2"))

	geo := func(addr netip.Addr) string {
		if addr == netip.MustParseAddr("10.0.0.1") {
			return "ru"
		}
		return "us"
	}
	p.FullRebuild(func(fn func(node.Hash, *node.NodeEntry) bool) {
		fn(hRU, eRU)
		fn(hUS, eUS)
	}, alwaysLookup, geo)

	if p.View().Contains(hRU) || !p.View().Contains(hUS) {
		t.Fatalf("expected RU blocked and US routable, size=%d", p.View().Size())
	}
}

func TestPlatformFixedEgressFallbackLifecycle(t *testing.T) {
	if err := SetPlatformFixedIPsFilePath(""); err != nil {
		t.Fatalf("SetPlatformFixedIPsFilePath: %v", err)
	}
	t.Cleanup(func() {
		_, _ = SetPlatformFixedEgressIP("p-fb", "", false)
	})

	p := NewPlatform("p-fb", "FallbackTest", nil, nil)
	hPin := makeHash(`{"id":"pin"}`)
	ePin := makeFullyRoutableEntry(hPin, "sub1")
	ePin.SetEgressIP(netip.MustParseAddr("198.51.100.1"))

	hOther := makeHash(`{"id":"other"}`)
	eOther := makeFullyRoutableEntry(hOther, "sub1")
	eOther.SetEgressIP(netip.MustParseAddr("198.51.100.2"))

	entries := map[node.Hash]*node.NodeEntry{hPin: ePin, hOther: eOther}
	poolRange := func(fn func(node.Hash, *node.NodeEntry) bool) {
		for h, e := range entries {
			if !fn(h, e) {
				return
			}
		}
	}
	getEntry := func(h node.Hash) (*node.NodeEntry, bool) {
		e, ok := entries[h]
		return e, ok
	}

	if _, err := SetPlatformFixedEgressIP("p-fb", "198.51.100.1", true); err != nil {
		t.Fatalf("SetPlatformFixedEgressIP: %v", err)
	}

	// 1. Pinned node healthy -> strict mode (only pinned node).
	p.FullRebuild(poolRange, alwaysLookup, usGeoLookup)
	if p.FixedEgressFallbackActive() || !p.View().Contains(hPin) || p.View().Contains(hOther) {
		t.Fatalf("expected strict mode with only pinned node, fallback=%v size=%d", p.FixedEgressFallbackActive(), p.View().Size())
	}

	// 2. Pinned node fails -> NotifyDirtyNeedsRebuild requests rebuild -> enters fallback mode.
	ePin.CircuitOpenSince.Store(time.Now().UnixNano())
	if !p.NotifyDirtyNeedsRebuild(hPin, getEntry, alwaysLookup, usGeoLookup) {
		t.Fatalf("expected rebuild signal when pinned node fails")
	}
	p.FullRebuild(poolRange, alwaysLookup, usGeoLookup)
	if !p.FixedEgressFallbackActive() || !p.View().Contains(hOther) || p.View().Contains(hPin) {
		t.Fatalf("expected fallback mode with other node, fallback=%v size=%d", p.FixedEgressFallbackActive(), p.View().Size())
	}

	// 3. Pinned node recovers -> NotifyDirtyNeedsRebuild requests rebuild -> returns to strict mode.
	ePin.CircuitOpenSince.Store(0)
	if !p.NotifyDirtyNeedsRebuild(hPin, getEntry, alwaysLookup, usGeoLookup) {
		t.Fatalf("expected rebuild signal when pinned node recovers")
	}
	p.FullRebuild(poolRange, alwaysLookup, usGeoLookup)
	if p.FixedEgressFallbackActive() || !p.View().Contains(hPin) || p.View().Contains(hOther) {
		t.Fatalf("expected return to strict mode, fallback=%v size=%d", p.FixedEgressFallbackActive(), p.View().Size())
	}
}
