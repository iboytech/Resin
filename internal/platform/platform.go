package platform

import (
	"net/netip"
	"regexp"
	"sync"
	"sync/atomic"

	"github.com/Resinat/Resin/internal/node"
)

// DefaultPlatformID is the well-known UUID of the built-in Default platform.
const DefaultPlatformID = "00000000-0000-0000-0000-000000000000"

// DefaultPlatformName is the built-in platform name.
const DefaultPlatformName = "Default"

// GeoLookupFunc resolves an IP address to a lowercase ISO country code.
type GeoLookupFunc func(netip.Addr) string

// PoolRangeFunc iterates all nodes in the global pool.
type PoolRangeFunc func(fn func(node.Hash, *node.NodeEntry) bool)

// GetEntryFunc retrieves a node entry from the global pool by hash.
type GetEntryFunc func(node.Hash) (*node.NodeEntry, bool)

// Platform represents a routing platform with its filtered routable view.
type Platform struct {
	ID   string
	Name string

	// Filter configuration.
	RegexFilters  node.TagFilter
	RegionFilters []string // lowercase ISO codes, supports negation "!xx"

	// Other config fields.
	StickyTTLNs                      int64
	ReverseProxyMissAction           string
	ReverseProxyEmptyAccountBehavior string
	ReverseProxyFixedAccountHeader   string
	ReverseProxyFixedAccountHeaders  []string
	AllocationPolicy                 AllocationPolicy
	PassiveCircuitBreakerDisabled    bool

	// Routable view & its lock.
	// viewMu serializes both FullRebuild and NotifyDirty.
	view   *RoutableView
	viewMu sync.Mutex

	// fixedFallbackActive is true while an egress pin with Fallback enabled has
	// no routable node and the view temporarily contains all base-eligible nodes.
	fixedFallbackActive atomic.Bool
}

// FixedEgressFallbackActive reports whether the platform currently routes via
// fallback nodes because its pinned egress IP has no routable node.
func (p *Platform) FixedEgressFallbackActive() bool {
	return p.fixedFallbackActive.Load()
}

// NewPlatform creates a Platform with an empty routable view.
// The regex slice is treated as MUST rules for compatibility with internal callers.
func NewPlatform(id, name string, regexFilters []*regexp.Regexp, regionFilters []string) *Platform {
	return NewPlatformWithTagFilter(id, name, node.TagFilter{Must: regexFilters}, regionFilters)
}

// NewPlatformWithTagFilter creates a Platform with compiled line-oriented tag rules.
func NewPlatformWithTagFilter(id, name string, regexFilters node.TagFilter, regionFilters []string) *Platform {
	return &Platform{
		ID:            id,
		Name:          name,
		RegexFilters:  regexFilters,
		RegionFilters: regionFilters,
		view:          NewRoutableView(),
	}
}

// View returns the platform's routable view as a read-only interface.
// External callers cannot Add/Remove/Clear — only FullRebuild and NotifyDirty can mutate.
func (p *Platform) View() ReadOnlyView {
	return p.view
}

// FullRebuild clears the routable view and re-evaluates all nodes from the pool.
// Acquires viewMu — any concurrent NotifyDirty calls block until rebuild completes.
func (p *Platform) FullRebuild(
	poolRange PoolRangeFunc,
	subLookup node.SubLookupFunc,
	geoLookup GeoLookupFunc,
) {
	p.viewMu.Lock()
	defer p.viewMu.Unlock()

	p.view.Clear()
	fixed, hasFixed := GetPlatformFixedEgress(p.ID)
	var fallbackCandidates []node.Hash
	strictCount := 0
	poolRange(func(h node.Hash, entry *node.NodeEntry) bool {
		if !p.evaluateNodeWithOptions(entry, subLookup, geoLookup, true) {
			return true
		}
		switch {
		case !hasFixed:
			p.view.Add(h)
		case entry.GetEgressIP().Unmap() == fixed.IP:
			p.view.Add(h)
			strictCount++
		case fixed.Fallback:
			fallbackCandidates = append(fallbackCandidates, h)
		}
		return true
	})

	fallback := hasFixed && fixed.Fallback && strictCount == 0
	if fallback {
		for _, h := range fallbackCandidates {
			p.view.Add(h)
		}
	}
	p.fixedFallbackActive.Store(fallback)
}

// NotifyDirty re-evaluates a single node and adds/removes it from the view.
// Acquires viewMu — serialized with FullRebuild.
func (p *Platform) NotifyDirty(
	h node.Hash,
	getEntry GetEntryFunc,
	subLookup node.SubLookupFunc,
	geoLookup GeoLookupFunc,
) {
	_ = p.NotifyDirtyNeedsRebuild(h, getEntry, subLookup, geoLookup)
}

// NotifyDirtyNeedsRebuild re-evaluates a single node and reports whether the
// egress-pin fallback mode must switch (strict <-> fallback). When it returns
// true the caller should run FullRebuild; such switches are rare.
func (p *Platform) NotifyDirtyNeedsRebuild(
	h node.Hash,
	getEntry GetEntryFunc,
	subLookup node.SubLookupFunc,
	geoLookup GeoLookupFunc,
) bool {
	p.viewMu.Lock()
	defer p.viewMu.Unlock()

	fixed, hasFixed := GetPlatformFixedEgress(p.ID)
	fallbackActive := p.fixedFallbackActive.Load()
	if fallbackActive && (!hasFixed || !fixed.Fallback) {
		// Pin config changed while in fallback; recompute from scratch.
		return true
	}

	entry, ok := getEntry(h)
	base := ok && p.evaluateNodeWithOptions(entry, subLookup, geoLookup, true)
	matchesFixed := base && hasFixed && entry.GetEgressIP().Unmap() == fixed.IP

	switch {
	case !hasFixed:
		p.setRoutable(h, base)
		return false
	case fallbackActive:
		if matchesFixed {
			return true // pinned IP recovered: switch back to strict mode
		}
		p.setRoutable(h, base)
		return false
	default:
		p.setRoutable(h, matchesFixed)
		return fixed.Fallback && p.view.Size() == 0
	}
}

func (p *Platform) setRoutable(h node.Hash, routable bool) {
	if routable {
		p.view.Add(h)
	} else {
		p.view.Remove(h)
	}
}

// MatchesBaseFilters reports whether entry satisfies all platform routing rules
// except the temporary fixed egress IP override.
func (p *Platform) MatchesBaseFilters(
	entry *node.NodeEntry,
	subLookup node.SubLookupFunc,
	geoLookup GeoLookupFunc,
) bool {
	return p.evaluateNodeWithOptions(entry, subLookup, geoLookup, true)
}

// evaluateNode checks all filter conditions for platform routability.
func (p *Platform) evaluateNode(
	entry *node.NodeEntry,
	subLookup node.SubLookupFunc,
	geoLookup GeoLookupFunc,
) bool {
	return p.evaluateNodeWithOptions(entry, subLookup, geoLookup, false)
}

func (p *Platform) evaluateNodeWithOptions(
	entry *node.NodeEntry,
	subLookup node.SubLookupFunc,
	geoLookup GeoLookupFunc,
	ignoreFixedIP bool,
) bool {
	// 0. Disabled nodes are never routable.
	if entry.IsDisabledBySubscriptions(subLookup) {
		return false
	}

	// 1. Healthy for routing (outbound ready + circuit not open).
	if !entry.IsHealthy() {
		return false
	}

	// 2. Tag regex match.
	if !entry.MatchTagFilter(p.RegexFilters, subLookup) {
		return false
	}

	// 3. Egress IP must be known and not globally blocked.
	egressIP := entry.GetEgressIP()
	if !egressIP.IsValid() {
		return false
	}
	if IsEgressIPBlocked(egressIP) {
		return false
	}
	if !ignoreFixedIP {
		if fixed, ok := GetPlatformFixedEgress(p.ID); ok && egressIP.Unmap() != fixed.IP {
			return false
		}
	}

	// 3.1 Global region blocklist.
	if HasBlockedRegions() && IsRegionBlocked(entry.GetRegion(geoLookup)) {
		return false
	}

	// 4. Region filter (when configured).
	if len(p.RegionFilters) > 0 {
		region := entry.GetRegion(geoLookup)
		if !MatchRegionFilter(region, p.RegionFilters) {
			return false
		}
	}

	// 5. Has at least one latency record.
	if !entry.HasLatency() {
		return false
	}

	return true
}

// MatchRegionFilter applies include/exclude region filters.
// Positive entries (xx) build an include set; negative entries (!xx) build an exclude set.
// Unknown regions never match when region filters are configured.
// Final result is: region known AND (include empty OR region in include) AND (region not in exclude).
func MatchRegionFilter(region string, filters []string) bool {
	if len(filters) == 0 {
		return true
	}
	if region == "" {
		return false
	}

	included := false
	hasInclude := false

	for _, filter := range filters {
		if len(filter) > 0 && filter[0] == '!' {
			if region == filter[1:] {
				return false
			}
			continue
		}
		hasInclude = true
		if region == filter {
			included = true
		}
	}

	if hasInclude && !included {
		return false
	}
	return true
}
