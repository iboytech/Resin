package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

type blacklistStateFile struct {
	Enabled bool `json:"enabled"`
}

var (
	globalBlacklistDisabled atomic.Bool // false (zero value) = enabled by default
	blacklistStateMu        sync.Mutex
	blacklistStatePath      string
)

// IsGlobalBlacklistEnabled reports whether global IP and region blacklists are
// currently enforced. Defaults to true.
func IsGlobalBlacklistEnabled() bool {
	return !globalBlacklistDisabled.Load()
}

// LoadBlacklistStateFile loads the persisted global blacklist enabled flag
// (missing file defaults to enabled=true).
func LoadBlacklistStateFile(path string) (bool, error) {
	blacklistStateMu.Lock()
	defer blacklistStateMu.Unlock()

	blacklistStatePath = strings.TrimSpace(path)
	if blacklistStatePath == "" {
		globalBlacklistDisabled.Store(false)
		return true, nil
	}
	raw, err := os.ReadFile(blacklistStatePath)
	if err != nil {
		if os.IsNotExist(err) {
			globalBlacklistDisabled.Store(false)
			return true, nil
		}
		return true, err
	}
	var st blacklistStateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		globalBlacklistDisabled.Store(false)
		return true, err
	}
	globalBlacklistDisabled.Store(!st.Enabled)
	return st.Enabled, nil
}

// SetGlobalBlacklistEnabled toggles global IP & region blacklist enforcement
// without modifying stored blacklist entries or scan cache.
func SetGlobalBlacklistEnabled(enabled bool) error {
	blacklistStateMu.Lock()
	defer blacklistStateMu.Unlock()

	if blacklistStatePath != "" {
		if err := os.MkdirAll(filepath.Dir(blacklistStatePath), 0o755); err != nil {
			return err
		}
		data, err := json.MarshalIndent(blacklistStateFile{Enabled: enabled}, "", "  ")
		if err != nil {
			return err
		}
		tmp := blacklistStatePath + ".tmp"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, blacklistStatePath); err != nil {
			return err
		}
	}
	globalBlacklistDisabled.Store(!enabled)
	return nil
}
