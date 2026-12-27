package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

var (
	platformIPFilterMu   sync.RWMutex
	platformIPFilterPath string
	bypassIPBlacklistIDs = map[string]struct{}{}
)

// InitPlatformIPFilter configures persistence under stateDir and loads platform-level
// IP blacklist bypass overrides if present.
func InitPlatformIPFilter(stateDir string) {
	if strings.TrimSpace(stateDir) == "" {
		return
	}
	path := filepath.Join(stateDir, "platform-ip-filter.json")
	platformIPFilterMu.Lock()
	platformIPFilterPath = path
	platformIPFilterMu.Unlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var payload struct {
		BypassIPBlacklistIDs []string `json:"bypass_ip_blacklist_ids"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return
	}
	next := make(map[string]struct{}, len(payload.BypassIPBlacklistIDs))
	for _, id := range payload.BypassIPBlacklistIDs {
		trimmed := strings.TrimSpace(id)
		if trimmed != "" {
			next[trimmed] = struct{}{}
		}
	}
	platformIPFilterMu.Lock()
	bypassIPBlacklistIDs = next
	platformIPFilterMu.Unlock()
}

// IsPlatformBypassingIPBlacklist reports whether platformID overrides and bypasses
// the global egress IP / risk blacklist.
func IsPlatformBypassingIPBlacklist(platformID string) bool {
	if platformID == "" {
		return false
	}
	platformIPFilterMu.RLock()
	_, ok := bypassIPBlacklistIDs[platformID]
	platformIPFilterMu.RUnlock()
	return ok
}

// SetPlatformBypassIPBlacklist updates and persists whether platformID bypasses
// the global egress IP / risk blacklist.
func SetPlatformBypassIPBlacklist(platformID string, bypass bool) error {
	id := strings.TrimSpace(platformID)
	if id == "" {
		return nil
	}
	platformIPFilterMu.Lock()
	if bypass {
		bypassIPBlacklistIDs[id] = struct{}{}
	} else {
		delete(bypassIPBlacklistIDs, id)
	}
	path := platformIPFilterPath
	ids := make([]string, 0, len(bypassIPBlacklistIDs))
	for k := range bypassIPBlacklistIDs {
		ids = append(ids, k)
	}
	platformIPFilterMu.Unlock()

	if path == "" {
		return nil
	}
	sort.Strings(ids)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(struct {
		BypassIPBlacklistIDs []string `json:"bypass_ip_blacklist_ids"`
	}{
		BypassIPBlacklistIDs: ids,
	}, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
