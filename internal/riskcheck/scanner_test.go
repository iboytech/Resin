package riskcheck

import (
	"errors"
	"testing"
)

func TestConfigNormalize(t *testing.T) {
	cfg := DefaultConfig()
	norm, err := cfg.Normalize()
	if err != nil {
		t.Fatalf("DefaultConfig.Normalize: %v", err)
	}
	if norm.Provider != ProviderProxyCheck || norm.Threshold != 75 || norm.CacheTTLHours != 168 {
		t.Fatalf("unexpected normalized config: %+v", norm)
	}

	bad := cfg
	bad.Provider = "unknown"
	if _, err := bad.Normalize(); err == nil {
		t.Fatalf("expected error on unknown provider")
	}

	bad2 := cfg
	bad2.Threshold = 0
	if _, err := bad2.Normalize(); err == nil {
		t.Fatalf("expected error on threshold=0")
	}
}

func TestScoreToLevel(t *testing.T) {
	if scoreToLevel(0) != "low" || scoreToLevel(30) != "medium" || scoreToLevel(60) != "high" || scoreToLevel(85) != "very high" {
		t.Fatalf("unexpected score levels")
	}
}

func TestIsRateLimitOrBlockErr(t *testing.T) {
	if !isRateLimitOrBlockErr(errors.New("proxycheck http 429")) {
		t.Fatalf("expected 429 to match rate limit")
	}
	if !isRateLimitOrBlockErr(errors.New("proxycheck status=denied daily limit reached")) {
		t.Fatalf("expected denied/limit to match rate limit")
	}
	if isRateLimitOrBlockErr(errors.New("context deadline exceeded")) {
		t.Fatalf("timeout should not be classified as rate limit")
	}
}
