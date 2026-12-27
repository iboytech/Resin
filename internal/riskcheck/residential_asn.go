package riskcheck

import (
	_ "embed"
	"encoding/json"
	"strconv"
	"strings"
)

// Curated residential ISP ASN dataset (nanoip-org/residential-asn-dataset, CC BY 4.0):
// 33 countries, ~1,390 verified residential ISPs with hosting/cloud/satellite excluded.
//
//go:embed residential_asn_data.json
var embeddedResidentialASNJSON []byte

var (
	curatedResASNGlobal map[uint32]struct{}
	curatedResASNByCC   map[string]map[uint32]struct{}
)

func init() {
	curatedResASNGlobal = make(map[uint32]struct{}, 1500)
	curatedResASNByCC = make(map[string]map[uint32]struct{}, 40)

	var raw map[string][]string
	if err := json.Unmarshal(embeddedResidentialASNJSON, &raw); err != nil {
		return
	}
	for cc, list := range raw {
		code := strings.ToLower(strings.TrimSpace(cc))
		if code == "" {
			continue
		}
		set := make(map[uint32]struct{}, len(list))
		for _, entry := range list {
			if n := ParseASNNumber(entry); n > 0 {
				set[n] = struct{}{}
				curatedResASNGlobal[n] = struct{}{}
			}
		}
		if len(set) > 0 {
			curatedResASNByCC[code] = set
		}
	}
}

// ParseASNNumber extracts the numeric ASN from strings like "AS5065", "AS5065 Bunny", or "5065".
func ParseASNNumber(raw string) uint32 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0
	}
	tok := strings.ToUpper(fields[0])
	tok = strings.TrimPrefix(tok, "AS")
	n, err := strconv.ParseUint(tok, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// HasCuratedResidentialCountry reports whether country code cc is covered by the curated dataset.
func HasCuratedResidentialCountry(cc string) bool {
	code := strings.ToLower(strings.TrimSpace(cc))
	if code == "" {
		return false
	}
	_, ok := curatedResASNByCC[code]
	return ok
}

// IsCuratedResidentialASN reports whether asn is in the curated residential ISP dataset
// (scoped by country code when cc is covered by the dataset).
func IsCuratedResidentialASN(cc string, asn uint32) bool {
	if asn == 0 {
		return false
	}
	code := strings.ToLower(strings.TrimSpace(cc))
	if code != "" {
		if set, covered := curatedResASNByCC[code]; covered {
			_, ok := set[asn]
			return ok
		}
	}
	_, ok := curatedResASNGlobal[asn]
	return ok
}
