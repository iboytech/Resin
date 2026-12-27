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
	disableDialRetryIDs  = map[string]struct{}{}
)

// InitPlatformIPFilter configures persistence under stateDir and loads platform-level
// IP blacklist bypass and dial retry overrides if present.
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
		DisableDialRetryIDs  []string `json:"disable_dial_retry_ids"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return
	}
	nextBypass := make(map[string]struct{}, len(payload.BypassIPBlacklistIDs))
	for _, id := range payload.BypassIPBlacklistIDs {
		trimmed := strings.TrimSpace(id)
		if trimmed != "" {
			nextBypass[trimmed] = struct{}{}
		}
	}
	nextDisableRetry := make(map[string]struct{}, len(payload.DisableDialRetryIDs))
	for _, id := range payload.DisableDialRetryIDs {
		trimmed := strings.TrimSpace(id)
		if trimmed != "" {
			nextDisableRetry[trimmed] = struct{}{}
		}
	}
	platformIPFilterMu.Lock()
	bypassIPBlacklistIDs = nextBypass
	disableDialRetryIDs = nextDisableRetry
	platformIPFilterMu.Unlock()
}

func persistPlatformIPFilterLocked() error {
	path := platformIPFilterPath
	if path == "" {
		return nil
	}
	bypassIDs := make([]string, 0, len(bypassIPBlacklistIDs))
	for k := range bypassIPBlacklistIDs {
		bypassIDs = append(bypassIDs, k)
	}
	disableRetryIDs := make([]string, 0, len(disableDialRetryIDs))
	for k := range disableDialRetryIDs {
		disableRetryIDs = append(disableRetryIDs, k)
	}
	sort.Strings(bypassIDs)
	sort.Strings(disableRetryIDs)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(struct {
		BypassIPBlacklistIDs []string `json:"bypass_ip_blacklist_ids"`
		DisableDialRetryIDs  []string `json:"disable_dial_retry_ids"`
	}{
		BypassIPBlacklistIDs: bypassIDs,
		DisableDialRetryIDs:  disableRetryIDs,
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
	defer platformIPFilterMu.Unlock()
	if bypass {
		bypassIPBlacklistIDs[id] = struct{}{}
	} else {
		delete(bypassIPBlacklistIDs, id)
	}
	return persistPlatformIPFilterLocked()
}

// IsPlatformDialRetryEnabled reports whether stateless tunnel dial retry is enabled for platformID.
// Defaults to true for all platforms unless explicitly disabled.
func IsPlatformDialRetryEnabled(platformID string) bool {
	if platformID == "" {
		return true
	}
	platformIPFilterMu.RLock()
	_, disabled := disableDialRetryIDs[platformID]
	platformIPFilterMu.RUnlock()
	return !disabled
}

// SetPlatformDialRetryEnabled updates and persists whether stateless dial retry is enabled for platformID.
func SetPlatformDialRetryEnabled(platformID string, enabled bool) error {
	id := strings.TrimSpace(platformID)
	if id == "" {
		return nil
	}
	platformIPFilterMu.Lock()
	defer platformIPFilterMu.Unlock()
	if enabled {
		delete(disableDialRetryIDs, id)
	} else {
		disableDialRetryIDs[id] = struct{}{}
	}
	return persistPlatformIPFilterLocked()
}
