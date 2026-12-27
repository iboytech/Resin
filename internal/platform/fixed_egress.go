package platform

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

// FixedEgress pins a platform to a single egress IP.
//
// When Fallback is false the pin is strict: if no healthy node exposes the
// pinned IP, the platform has zero routable nodes (never silently switches IP).
// When Fallback is true the platform temporarily routes through every node that
// satisfies its normal filters, and switches back as soon as the pinned IP has
// a routable node again.
type FixedEgress struct {
	IP       netip.Addr
	Fallback bool
}

type fixedEgressFileEntry struct {
	IP       string `json:"ip"`
	Fallback bool   `json:"fallback"`
}

var (
	platformFixedEgress     atomic.Pointer[map[string]FixedEgress]
	platformFixedEgressMu   sync.Mutex
	platformFixedEgressPath string
)

// GetPlatformFixedEgress returns the egress pin configured for platformID.
func GetPlatformFixedEgress(platformID string) (FixedEgress, bool) {
	snap := platformFixedEgress.Load()
	if snap == nil {
		return FixedEgress{}, false
	}
	fe, ok := (*snap)[platformID]
	return fe, ok && fe.IP.IsValid()
}

// GetPlatformFixedEgressIP returns only the pinned IP of platformID.
func GetPlatformFixedEgressIP(platformID string) (netip.Addr, bool) {
	fe, ok := GetPlatformFixedEgress(platformID)
	return fe.IP, ok
}

// SetPlatformFixedIPsFilePath configures and loads the JSON file backing egress pins.
// An empty path keeps pins in memory only.
func SetPlatformFixedIPsFilePath(path string) error {
	platformFixedEgressMu.Lock()
	defer platformFixedEgressMu.Unlock()

	platformFixedEgressPath = strings.TrimSpace(path)
	next := make(map[string]FixedEgress)
	if platformFixedEgressPath != "" {
		raw, err := os.ReadFile(platformFixedEgressPath)
		switch {
		case err == nil:
			parsed, parseErr := parseFixedEgressFile(raw)
			if parseErr != nil {
				return parseErr
			}
			next = parsed
		case !os.IsNotExist(err):
			return err
		}
	}
	platformFixedEgress.Store(&next)
	return nil
}

// parseFixedEgressFile accepts both {"id":{"ip":"..","fallback":true}} and the
// legacy {"id":"1.2.3.4"} layout.
func parseFixedEgressFile(raw []byte) (map[string]FixedEgress, error) {
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	out := make(map[string]FixedEgress, len(entries))
	for platformID, msg := range entries {
		var fe fixedEgressFileEntry
		var legacyIP string
		if json.Unmarshal(msg, &legacyIP) == nil {
			fe.IP = legacyIP
			fe.Fallback = true
		} else if err := json.Unmarshal(msg, &fe); err != nil {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(fe.IP))
		if err != nil {
			continue
		}
		out[platformID] = FixedEgress{IP: addr.Unmap(), Fallback: fe.Fallback}
	}
	return out, nil
}

func persistFixedEgressLocked(m map[string]FixedEgress) error {
	if platformFixedEgressPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(platformFixedEgressPath), 0o755); err != nil {
		return err
	}
	serializable := make(map[string]fixedEgressFileEntry, len(m))
	for platformID, fe := range m {
		serializable[platformID] = fixedEgressFileEntry{IP: fe.IP.String(), Fallback: fe.Fallback}
	}
	data, err := json.MarshalIndent(serializable, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := platformFixedEgressPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpPath, platformFixedEgressPath)
}

// SetPlatformFixedEgressIP pins (or clears, when rawIP is empty) a platform's egress IP.
// It returns the canonical pinned IP, or "" when cleared.
func SetPlatformFixedEgressIP(platformID, rawIP string, fallback bool) (string, error) {
	platformID = strings.TrimSpace(platformID)
	if platformID == "" {
		return "", fmt.Errorf("platform_id must be non-empty")
	}
	rawIP = strings.TrimSpace(rawIP)

	var addr netip.Addr
	if rawIP != "" {
		parsed, err := netip.ParseAddr(rawIP)
		if err != nil {
			return "", fmt.Errorf("invalid ip %q: %w", rawIP, err)
		}
		addr = parsed.Unmap()
	}

	platformFixedEgressMu.Lock()
	defer platformFixedEgressMu.Unlock()

	next := make(map[string]FixedEgress)
	if cur := platformFixedEgress.Load(); cur != nil {
		for k, v := range *cur {
			next[k] = v
		}
	}
	if rawIP == "" {
		delete(next, platformID)
	} else {
		next[platformID] = FixedEgress{IP: addr, Fallback: fallback}
	}

	if err := persistFixedEgressLocked(next); err != nil {
		return "", err
	}
	platformFixedEgress.Store(&next)
	if rawIP == "" {
		return "", nil
	}
	return addr.String(), nil
}
