package riskcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProviderMeta describes a registered IP risk data source for UI/API discovery.
type ProviderMeta struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	RequiresAPIKey bool   `json:"requires_api_key"`
	SupportsAPIKey bool   `json:"supports_api_key"`
}

// Provider is the extension interface for pluggable IP risk sources.
// To add a new source, implement Provider and call RegisterProvider in init().
type Provider interface {
	Meta() ProviderMeta
	Check(ctx context.Context, client *http.Client, ip string, apiKey string) (Result, error)
}

var (
	providerRegistryMu sync.RWMutex
	providerRegistry   = map[string]Provider{}
)

// RegisterProvider registers a pluggable risk provider by its lowercase ID.
func RegisterProvider(p Provider) {
	if p == nil {
		return
	}
	id := strings.ToLower(strings.TrimSpace(p.Meta().ID))
	if id == "" {
		return
	}
	providerRegistryMu.Lock()
	providerRegistry[id] = p
	providerRegistryMu.Unlock()
}

// GetProvider looks up a registered provider by ID.
func GetProvider(id string) (Provider, bool) {
	providerRegistryMu.RLock()
	defer providerRegistryMu.RUnlock()
	p, ok := providerRegistry[strings.ToLower(strings.TrimSpace(id))]
	return p, ok
}

// ListProviders returns metadata for all registered providers in stable order.
func ListProviders() []ProviderMeta {
	providerRegistryMu.RLock()
	defer providerRegistryMu.RUnlock()
	order := map[string]int{
		ProviderBlocklists:     1,
		ProviderBlocklistsBoth: 2,
		ProviderProxyCheck:     3,
		ProviderScamalytics:    4,
		ProviderBoth:           5,
		ProviderAbuseIPDB:      6,
	}
	out := make([]ProviderMeta, 0, len(providerRegistry))
	for _, p := range providerRegistry {
		out = append(out, p.Meta())
	}
	sort.Slice(out, func(i, j int) bool {
		oi, okI := order[out[i].ID]
		oj, okJ := order[out[j].ID]
		if okI && okJ && oi != oj {
			return oi < oj
		}
		if okI != okJ {
			return okI
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ProviderClient dispatches IP risk lookups to registered providers.
type ProviderClient struct {
	httpClient *http.Client
}

func NewProviderClient() *ProviderClient {
	return &ProviderClient{
		httpClient: &http.Client{
			Timeout: 12 * time.Second,
		},
	}
}

func (c *ProviderClient) Check(ctx context.Context, ip, providerID, apiKey string) (Result, error) {
	return c.CheckWithClient(ctx, c.httpClient, ip, providerID, apiKey)
}

// CheckWithClient dispatches IP risk lookups using a caller-supplied http.Client
// (e.g. routed through a Resin proxy node when direct requests hit rate limits).
func (c *ProviderClient) CheckWithClient(ctx context.Context, client *http.Client, ip, providerID, apiKey string) (Result, error) {
	p, ok := GetProvider(providerID)
	if !ok {
		return Result{}, fmt.Errorf("unknown risk provider %q", providerID)
	}
	if client == nil {
		client = c.httpClient
	}
	return p.Check(ctx, client, ip, apiKey)
}

func scoreToLevel(score int) string {
	switch {
	case score >= 75:
		return "very high"
	case score >= 50:
		return "high"
	case score >= 25:
		return "medium"
	default:
		return "low"
	}
}

func init() {
	RegisterProvider(&blocklistsProvider{})
	RegisterProvider(&blocklistsBothProvider{})
	RegisterProvider(&proxyCheckProvider{})
	RegisterProvider(&scamalyticsProvider{})
	RegisterProvider(&bothProvider{})
	RegisterProvider(&abuseIPDBProvider{})
}

// --- Built-in Provider 0: Open-Source Blocklists (0ms local memory lookup, 24h auto-refresh) ---

type blocklistsProvider struct{}

func (p *blocklistsProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:             ProviderBlocklists,
		Name:           "开源黑名单库 (Spamhaus / FireHOL / IPsum / proxifly)",
		Description:    "免 Key 无限流，内置 6 大公开黑名单每日自动更新，毫秒级全量检测",
		RequiresAPIKey: false,
		SupportsAPIKey: false,
	}
}

func (p *blocklistsProvider) Check(ctx context.Context, client *http.Client, ip, _ string) (Result, error) {
	hits, score, isProxy, err := defaultBlocklistEngine.Match(ctx, client, ip)
	if err != nil {
		return Result{}, err
	}
	var tags []string
	if isProxy {
		tags = append(tags, "proxy")
	}
	return Result{
		IP:         ip,
		Score:      score,
		RiskLevel:  scoreToLevel(score),
		Provider:   ProviderBlocklists,
		IsProxy:    isProxy,
		Tags:       tags,
		Blacklists: hits,
		CheckedAt:  time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// --- Built-in Provider 0.5: Open-Source Blocklists + Dual-Source (fast-path local, fallback online) ---

type blocklistsBothProvider struct{}

func (p *blocklistsBothProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:             ProviderBlocklistsBoth,
		Name:           "开源黑名单 + 双源交叉 (推荐)",
		Description:    "先 0ms 过开源黑名单（每日自动更新），命中直接判定省额度；未命中再走 proxycheck + Scamalytics",
		RequiresAPIKey: false,
		SupportsAPIKey: true,
	}
}

func (p *blocklistsBothProvider) Check(ctx context.Context, client *http.Client, ip, apiKey string) (Result, error) {
	hits, score, isProxy, err := defaultBlocklistEngine.Match(ctx, client, ip)
	if err == nil && len(hits) > 0 {
		var tags []string
		if isProxy {
			tags = append(tags, "proxy")
		}
		return Result{
			IP:         ip,
			Score:      score,
			RiskLevel:  scoreToLevel(score),
			Provider:   ProviderBlocklistsBoth,
			IsProxy:    isProxy,
			Tags:       tags,
			Blacklists: hits,
			CheckedAt:  time.Now().UTC().Format(time.RFC3339),
		}, nil
	}

	bp, _ := GetProvider(ProviderBoth)
	res, err := bp.Check(ctx, client, ip, apiKey)
	if err != nil {
		return Result{}, err
	}
	res.Provider = ProviderBlocklistsBoth
	return res, nil
}

// --- Built-in Provider 1: proxycheck.io ---

type proxyCheckProvider struct{}

func (p *proxyCheckProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:             ProviderProxyCheck,
		Name:           "proxycheck.io",
		Description:    "免 Key 每天 1000 次，可选填 Key 提额",
		RequiresAPIKey: false,
		SupportsAPIKey: true,
	}
}

func (p *proxyCheckProvider) Check(ctx context.Context, client *http.Client, ip, apiKey string) (Result, error) {
	q := url.Values{}
	q.Set("vpn", "1")
	q.Set("risk", "1")
	q.Set("asn", "1")
	if apiKey != "" {
		q.Set("key", apiKey)
	}
	endpoint := fmt.Sprintf("https://proxycheck.io/v2/%s?%s", url.PathEscape(ip), q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("User-Agent", "Resin-RiskCheck/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("proxycheck http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return Result{}, err
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return Result{}, fmt.Errorf("proxycheck decode: %w", err)
	}
	var status string
	if sRaw, ok := raw["status"]; ok {
		_ = json.Unmarshal(sRaw, &status)
	}
	if status != "ok" && status != "warning" {
		var msg string
		if mRaw, ok := raw["message"]; ok {
			_ = json.Unmarshal(mRaw, &msg)
		}
		return Result{}, fmt.Errorf("proxycheck status=%s %s", status, msg)
	}

	entryRaw, ok := raw[ip]
	if !ok {
		return Result{}, fmt.Errorf("proxycheck missing ip entry for %s", ip)
	}
	var entry struct {
		Proxy   string `json:"proxy"`
		Type    string `json:"type"`
		Risk    int    `json:"risk"`
		ISOCode string `json:"isocode"`
	}
	if err := json.Unmarshal(entryRaw, &entry); err != nil {
		return Result{}, fmt.Errorf("proxycheck entry decode: %w", err)
	}

	isProxy := strings.EqualFold(entry.Proxy, "yes")
	ipType := strings.TrimSpace(entry.Type)
	return Result{
		IP:          ip,
		Score:       entry.Risk,
		RiskLevel:   scoreToLevel(entry.Risk),
		Provider:    ProviderProxyCheck,
		IsProxy:     isProxy,
		IPType:      ipType,
		CountryCode: strings.ToLower(strings.TrimSpace(entry.ISOCode)),
		Tags:        NormalizeTags(ipType, isProxy),
		CheckedAt:   time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// --- Built-in Provider 2: Scamalytics public page ---

var (
	scamalyticsScoreRe = regexp.MustCompile(`"score"\s*:\s*"(\d+)"`)
	scamalyticsRiskRe  = regexp.MustCompile(`"risk"\s*:\s*"([^"]+)"`)
)

type scamalyticsProvider struct{}

func (p *scamalyticsProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:             ProviderScamalytics,
		Name:           "Scamalytics",
		Description:    "免 Key 公开欺诈评分（0-100）",
		RequiresAPIKey: false,
		SupportsAPIKey: false,
	}
}

func (p *scamalyticsProvider) Check(ctx context.Context, client *http.Client, ip, _ string) (Result, error) {
	endpoint := fmt.Sprintf("https://scamalytics.com/ip/%s", url.PathEscape(ip))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("scamalytics http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return Result{}, err
	}
	text := string(body)

	scoreMatch := scamalyticsScoreRe.FindStringSubmatch(text)
	if len(scoreMatch) < 2 {
		return Result{}, fmt.Errorf("scamalytics score not found in response")
	}
	score, err := strconv.Atoi(scoreMatch[1])
	if err != nil {
		return Result{}, err
	}
	riskLevel := scoreToLevel(score)
	if riskMatch := scamalyticsRiskRe.FindStringSubmatch(text); len(riskMatch) >= 2 {
		riskLevel = strings.ToLower(strings.TrimSpace(riskMatch[1]))
	}

	isProxy := score >= 50
	return Result{
		IP:        ip,
		Score:     score,
		RiskLevel: riskLevel,
		Provider:  ProviderScamalytics,
		IsProxy:   isProxy,
		Tags:      NormalizeTags("", isProxy),
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// --- Built-in Provider 3: Dual-source max(proxycheck, scamalytics) ---

type bothProvider struct{}

func (p *bothProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:             ProviderBoth,
		Name:           "双源交叉 (proxycheck + Scamalytics)",
		Description:    "免 Key，双源查询取最高风险分",
		RequiresAPIKey: false,
		SupportsAPIKey: true,
	}
}

func (p *bothProvider) Check(ctx context.Context, client *http.Client, ip, apiKey string) (Result, error) {
	pc, _ := GetProvider(ProviderProxyCheck)
	sc, _ := GetProvider(ProviderScamalytics)
	r1, err1 := pc.Check(ctx, client, ip, apiKey)
	r2, err2 := sc.Check(ctx, client, ip, "")
	if err1 != nil && err2 != nil {
		return Result{}, fmt.Errorf("proxycheck: %v; scamalytics: %v", err1, err2)
	}
	if err1 != nil {
		r2.Provider = ProviderBoth
		return r2, nil
	}
	if err2 != nil {
		r1.Provider = ProviderBoth
		return r1, nil
	}
	merged := r1
	merged.Provider = ProviderBoth
	if r2.Score > merged.Score {
		merged.Score = r2.Score
		merged.RiskLevel = r2.RiskLevel
	}
	return merged, nil
}

// --- Built-in Provider 4: AbuseIPDB (optional API key) ---

type abuseIPDBProvider struct{}

func (p *abuseIPDBProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:             ProviderAbuseIPDB,
		Name:           "AbuseIPDB",
		Description:    "需免费 API Key（每天 1000 次），专注滥用/黑产库",
		RequiresAPIKey: true,
		SupportsAPIKey: true,
	}
}

func (p *abuseIPDBProvider) Check(ctx context.Context, client *http.Client, ip, apiKey string) (Result, error) {
	if strings.TrimSpace(apiKey) == "" {
		return Result{}, fmt.Errorf("abuseipdb requires an API key")
	}
	endpoint := fmt.Sprintf("https://api.abuseipdb.com/api/v2/check?ipAddress=%s&maxAgeInDays=90", url.QueryEscape(ip))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Key", apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("abuseipdb http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return Result{}, err
	}
	var payload struct {
		Data struct {
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
			UsageType            string `json:"usageType"`
			CountryCode          string `json:"countryCode"`
			IsTor                bool   `json:"isTor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return Result{}, fmt.Errorf("abuseipdb decode: %w", err)
	}
	score := payload.Data.AbuseConfidenceScore
	isProxy := payload.Data.IsTor || score >= 50
	ipType := strings.TrimSpace(payload.Data.UsageType)
	return Result{
		IP:          ip,
		Score:       score,
		RiskLevel:   scoreToLevel(score),
		Provider:    ProviderAbuseIPDB,
		IsProxy:     isProxy,
		IPType:      ipType,
		CountryCode: strings.ToLower(strings.TrimSpace(payload.Data.CountryCode)),
		Tags:        NormalizeTags(ipType, isProxy),
		CheckedAt:   time.Now().UTC().Format(time.RFC3339),
	}, nil
}
