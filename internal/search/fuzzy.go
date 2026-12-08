package search

import (
	"math"
	"sort"
	"strings"
	"time"
	"unicode"

	"obtool/internal/protocol"
	"obtool/internal/tenantref"
)

type Match struct {
	Tenant protocol.TenantSummary
	Score  float64
}

// MatchTenants performs fzf-style multi-token fuzzy matching combined with Frecency ranking.
func MatchTenants(items []protocol.TenantSummary, query string, now time.Time) []Match {
	q := strings.TrimSpace(strings.ToLower(query))
	if q == "" {
		res := make([]Match, len(items))
		for i, item := range items {
			res[i] = Match{Tenant: item, Score: frecencyScore(item, now)}
		}
		sortMatches(res)
		return res
	}

	tokens := strings.Fields(q)
	var out []Match
	for _, item := range items {
		hay := buildSearchField(item)
		qualified := strings.ToLower(tenantref.Format(item.ClusterName, item.TenantName))
		totalScore := 0.0
		matchedAll := true
		for _, tok := range tokens {
			s, ok := fuzzyScore(tok, hay)
			if strings.ContainsRune(tok, '#') {
				if qualifiedScore, matches := fuzzyScore(tok, qualified); matches && (!ok || qualifiedScore > s) {
					s, ok = qualifiedScore, true
				}
			}
			if !ok {
				matchedAll = false
				break
			}
			totalScore += s
		}
		if !matchedAll {
			continue
		}
		legacy := strings.ToLower(tenantref.Legacy(item.ClusterName, item.TenantName))
		if qualified == q || legacy == q || strings.ToLower(item.TenantName) == q {
			totalScore += 500
		}
		totalScore += frecencyScore(item, now) * 10
		out = append(out, Match{Tenant: item, Score: totalScore})
	}
	sortMatches(out)
	return out
}

func sortMatches(matches []Match) {
	sort.SliceStable(matches, func(i, j int) bool {
		if math.Abs(matches[i].Score-matches[j].Score) > 1e-6 {
			return matches[i].Score > matches[j].Score
		}
		ki := tenantref.Legacy(matches[i].Tenant.ClusterName, matches[i].Tenant.TenantName)
		kj := tenantref.Legacy(matches[j].Tenant.ClusterName, matches[j].Tenant.TenantName)
		return ki < kj
	})
}

func buildSearchField(t protocol.TenantSummary) string {
	return strings.ToLower(strings.Join([]string{
		tenantref.Legacy(t.ClusterName, t.TenantName),
		t.Alias,
		t.Tags,
		t.CompatMode,
		t.OBVersion,
	}, " "))
}

func frecencyScore(t protocol.TenantSummary, now time.Time) float64 {
	if t.UseCount <= 0 || t.LastUsed == nil {
		return 0
	}
	hours := now.Sub(*t.LastUsed).Hours()
	if hours < 0 {
		hours = 0
	}
	// Half-life ~72h exponential decay
	decay := math.Exp(-hours / 104.0)
	return float64(t.UseCount) * (0.2 + decay)
}

// fuzzyScore computes an fzf-style ordered subsequence score with boundary & consecutive bonuses.
func fuzzyScore(pattern, text string) (float64, bool) {
	p := []rune(pattern)
	t := []rune(text)
	if len(p) == 0 {
		return 0, true
	}
	pi := 0
	score := 0.0
	prevMatchIdx := -2

	for ti := 0; ti < len(t) && pi < len(p); ti++ {
		if t[ti] != p[pi] {
			continue
		}
		score += 10
		if ti == prevMatchIdx+1 {
			score += 15 // consecutive bonus
		}
		if ti == 0 || isWordBoundary(t[ti-1]) {
			score += 12 // word boundary bonus
		}
		prevMatchIdx = ti
		pi++
	}
	if pi < len(p) {
		return 0, false
	}
	// Slight penalty for long spread
	score -= float64(len(t)) * 0.01
	return score, true
}

func isWordBoundary(r rune) bool {
	return unicode.IsSpace(r) || r == '#' || r == '/' || r == '_' || r == '-' || r == '.'
}

type ResolveKind int

const (
	ResolveNone ResolveKind = iota
	ResolveSingle
	ResolveAmbiguous
)

// ResolveTarget resolves a qualified tenant reference, tenant name, or fuzzy query.
// Duplicate tenant names across clusters return ResolveAmbiguous rather than silently picking one.
func ResolveTarget(items []protocol.TenantSummary, query string) (ResolveKind, *protocol.TenantSummary, []protocol.TenantSummary) {
	q := strings.TrimSpace(query)
	if q == "" {
		return ResolveNone, nil, nil
	}

	// 1. Exact qualified target in either format
	if strings.ContainsAny(q, "#/") {
		var qualified []protocol.TenantSummary
		for _, it := range items {
			if strings.EqualFold(tenantref.Format(it.ClusterName, it.TenantName), q) ||
				strings.EqualFold(tenantref.Legacy(it.ClusterName, it.TenantName), q) {
				qualified = append(qualified, it)
			}
		}
		switch len(qualified) {
		case 0:
		case 1:
			return ResolveSingle, &qualified[0], nil
		default:
			return ResolveAmbiguous, nil, qualified
		}
	}

	// 2. Exact tenant name match across all clusters
	var exactTenants []protocol.TenantSummary
	for _, it := range items {
		if strings.EqualFold(it.TenantName, q) {
			exactTenants = append(exactTenants, it)
		}
	}
	if len(exactTenants) == 1 {
		return ResolveSingle, &exactTenants[0], nil
	}
	if len(exactTenants) > 1 {
		return ResolveAmbiguous, nil, exactTenants
	}

	// A new-style qualified CLI target must name the intended cluster exactly.
	if strings.Contains(q, "#") && !strings.Contains(q, "/") {
		return ResolveNone, nil, nil
	}

	// 3. Fuzzy match fallback
	matches := MatchTenants(items, q, time.Now())
	if len(matches) == 0 {
		return ResolveNone, nil, nil
	}
	if len(matches) == 1 {
		t := matches[0].Tenant
		return ResolveSingle, &t, nil
	}
	cands := make([]protocol.TenantSummary, len(matches))
	for i, m := range matches {
		cands[i] = m.Tenant
	}
	return ResolveAmbiguous, nil, cands
}
