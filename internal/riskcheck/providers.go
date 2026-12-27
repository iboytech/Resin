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

// BatchProvider is an optional interface for providers supporting multi-IP batch queries.
type BatchProvider interface {
	CheckBatch(ctx context.Context, client *http.Client, ips []string, apiKey string) (map[string]Result, error)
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
		ProviderIPAPI:          6,
		ProviderAbuseIPDB:      7,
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

// CheckBatchWithClient runs a multi-IP batch lookup if the provider supports BatchProvider.
func (c *ProviderClient) CheckBatchWithClient(ctx context.Context, client *http.Client, ips []string, providerID, apiKey string) (map[string]Result, bool, error) {
	p, ok := GetProvider(providerID)
	if !ok {
		return nil, false, fmt.Errorf("unknown risk provider %q", providerID)
	}
	bp, supportsBatch := p.(BatchProvider)
	if !supportsBatch {
		return nil, false, nil
	}
	if client == nil {
		client = c.httpClient
	}
	res, err := bp.CheckBatch(ctx, client, ips, apiKey)
	return res, true, err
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
	RegisterProvider(&ipapiProvider{})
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

// --- Built-in Provider 1: proxycheck.io (single + batch up to 50 IPs/request) ---

type proxyCheckProvider struct {
	baseURL string // optional override for unit tests
}

func (p *proxyCheckProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:             ProviderProxyCheck,
		Name:           "proxycheck.io (支持批量加速)",
		Description:    "免 Key 每天 1000 次（可选填 Key），支持每批 50 个 IP 批量高速检测",
		RequiresAPIKey: false,
		SupportsAPIKey: true,
	}
}

func (p *proxyCheckProvider) apiBase() string {
	if p.baseURL != "" {
		return strings.TrimRight(p.baseURL, "/")
	}
	return "https://proxycheck.io/v2"
}

func parseProxyCheckEntry(ip string, entryRaw json.RawMessage) (Result, error) {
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

func (p *proxyCheckProvider) Check(ctx context.Context, client *http.Client, ip, apiKey string) (Result, error) {
	q := url.Values{}
	q.Set("vpn", "1")
	q.Set("risk", "1")
	q.Set("asn", "1")
	if apiKey != "" {
		q.Set("key", apiKey)
	}
	endpoint := fmt.Sprintf("%s/%s?%s", p.apiBase(), url.PathEscape(ip), q.Encode())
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
	return parseProxyCheckEntry(ip, entryRaw)
}

func (p *proxyCheckProvider) CheckBatch(ctx context.Context, client *http.Client, ips []string, apiKey string) (map[string]Result, error) {
	if len(ips) == 0 {
		return map[string]Result{}, nil
	}
	q := url.Values{}
	q.Set("vpn", "1")
	q.Set("risk", "1")
	q.Set("asn", "1")
	if apiKey != "" {
		q.Set("key", apiKey)
	}
	endpoint := fmt.Sprintf("%s/?%s", p.apiBase(), q.Encode())
	form := url.Values{}
	form.Set("ips", strings.Join(ips, ","))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Resin-RiskCheck/1.0")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxycheck batch http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, err
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("proxycheck batch decode: %w", err)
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
		return nil, fmt.Errorf("proxycheck batch status=%s %s", status, msg)
	}

	out := make(map[string]Result, len(ips))
	for _, ip := range ips {
		entryRaw, ok := raw[ip]
		if !ok {
			continue
		}
		if res, err := parseProxyCheckEntry(ip, entryRaw); err == nil {
			out[ip] = res
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("proxycheck batch returned 0 parsed entries")
	}
	return out, nil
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

// combineCrossScores calibrates two independent risk scores to reduce single-source
// false positives on clean residential ISPs while keeping confirmed high-risk proxies high.
func combineCrossScores(pcScore int, pcIsProxy bool, scamScore int) int {
	if pcIsProxy && pcScore >= 75 {
		if scamScore > pcScore {
			return scamScore
		}
		return pcScore
	}
	low, high := pcScore, scamScore
	if low > high {
		low, high = high, low
	}
	// Weighted cross-check: 40% lower + 60% higher (e.g. 0 & 50 -> 30; 80 & 90 -> 86).
	return (low*4 + high*6 + 5) / 10
}

// --- Built-in Provider 3: Dual-source cross-calibrated (proxycheck + scamalytics) ---

type bothProvider struct{}

func (p *bothProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:             ProviderBoth,
		Name:           "双源交叉 (proxycheck + Scamalytics)",
		Description:    "免 Key，双源交叉校准评分，降低单源误判家宽概率",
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
	merged.Score = combineCrossScores(r1.Score, r1.IsProxy, r2.Score)
	merged.RiskLevel = scoreToLevel(merged.Score)
	merged.Tags = MergeTags(r1.Tags, r2.Tags)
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

// --- Built-in Provider 5: ipapi.is (free API key: 1000/day) ---

type ipapiProvider struct{}

func (p *ipapiProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:             ProviderIPAPI,
		Name:           "ipapi.is",
		Description:    "需免费 API Key（每天 1000 次），精准识别机房/住宅/VPN/代理/Tor/滥用",
		RequiresAPIKey: true,
		SupportsAPIKey: true,
	}
}

func parseIPAPIAbuserScore(raw string) int {
	// Format example: "0.0042 (Low)" or "0.025 (Elevated)"
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v <= 0 {
		return 0
	}
	// Map 0.01 -> ~35, 0.03 -> ~75, 0.05+ -> 100
	score := int(v * 2500)
	if score > 100 {
		score = 100
	}
	return score
}

func (p *ipapiProvider) Check(ctx context.Context, client *http.Client, ip, apiKey string) (Result, error) {
	if strings.TrimSpace(apiKey) == "" {
		return Result{}, fmt.Errorf("ipapi.is requires a free API key")
	}
	q := url.Values{}
	q.Set("q", ip)
	q.Set("key", strings.TrimSpace(apiKey))
	endpoint := fmt.Sprintf("https://api.ipapi.is/?%s", q.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("User-Agent", "Resin-RiskCheck/1.0")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("ipapi.is http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return Result{}, err
	}

	var payload struct {
		Error        string `json:"error"`
		IsDatacenter bool   `json:"is_datacenter"`
		IsTor        bool   `json:"is_tor"`
		IsProxy      bool   `json:"is_proxy"`
		IsVPN        bool   `json:"is_vpn"`
		IsAbuser     bool   `json:"is_abuser"`
		IsMobile     bool   `json:"is_mobile"`
		Company      struct {
			Type        string `json:"type"`
			AbuserScore string `json:"abuser_score"`
		} `json:"company"`
		ASN struct {
			Type        string `json:"type"`
			AbuserScore string `json:"abuser_score"`
		} `json:"asn"`
		Location struct {
			CountryCode string `json:"country_code"`
		} `json:"location"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return Result{}, fmt.Errorf("ipapi.is decode: %w", err)
	}
	if payload.Error != "" {
		return Result{}, fmt.Errorf("ipapi.is error: %s", payload.Error)
	}

	score := 0
	if s := parseIPAPIAbuserScore(payload.Company.AbuserScore); s > score {
		score = s
	}
	if s := parseIPAPIAbuserScore(payload.ASN.AbuserScore); s > score {
		score = s
	}
	if payload.IsDatacenter && score < 35 {
		score = 35
	}
	if payload.IsVPN && score < 60 {
		score = 60
	}
	if payload.IsProxy && score < 75 {
		score = 75
	}
	if payload.IsAbuser && score < 80 {
		score = 80
	}
	if payload.IsTor && score < 95 {
		score = 95
	}

	ipType := strings.TrimSpace(payload.Company.Type)
	if ipType == "" {
		ipType = strings.TrimSpace(payload.ASN.Type)
	}
	if ipType == "" {
		if payload.IsDatacenter {
			ipType = "hosting"
		} else if payload.IsMobile {
			ipType = "mobile"
		}
	}
	isProxy := payload.IsProxy || payload.IsVPN || payload.IsTor
	tags := NormalizeTags(ipType, isProxy)
	if payload.IsDatacenter {
		hasDC := false
		for _, t := range tags {
			if t == "datacenter" {
				hasDC = true
				break
			}
		}
		if !hasDC {
			tags = append([]string{"datacenter"}, tags...)
		}
	}

	return Result{
		IP:          ip,
		Score:       score,
		RiskLevel:   scoreToLevel(score),
		Provider:    ProviderIPAPI,
		IsProxy:     isProxy,
		IPType:      ipType,
		CountryCode: strings.ToLower(strings.TrimSpace(payload.Location.CountryCode)),
		Tags:        tags,
		CheckedAt:   time.Now().UTC().Format(time.RFC3339),
	}, nil
}
