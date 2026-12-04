package provision

import (
	"fmt"
	"sort"
	"strings"
)

// ExpandBatchTenantNames expands either a prefix + suffixes list or a comma-separated name list
// into a deduplicated, identifier-validated list of tenant names.
func ExpandBatchTenantNames(rawNames []string, prefix string, suffixes []string) ([]string, error) {
	var candidates []string
	if len(suffixes) > 0 {
		pfx := strings.TrimSpace(prefix)
		if pfx == "" {
			return nil, fmt.Errorf("使用 --env-suffixes 批量展开时必须指定前缀名称")
		}
		pfx = strings.TrimRight(pfx, "_")
		for _, sfx := range suffixes {
			s := strings.TrimLeft(strings.TrimSpace(sfx), "_")
			if s == "" {
				continue
			}
			candidates = append(candidates, pfx+"_"+s)
		}
	} else {
		for _, rn := range rawNames {
			if t := strings.TrimSpace(rn); t != "" {
				candidates = append(candidates, t)
			}
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("未指定任何有效租户名")
	}
	seen := make(map[string]string, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, tn := range candidates {
		if err := ValidateIdentifier("租户名", tn); err != nil {
			return nil, err
		}
		if strings.EqualFold(tn, "sys") {
			return nil, fmt.Errorf("租户名不能为保留名称 sys")
		}
		low := strings.ToLower(tn)
		if prev, dup := seen[low]; dup {
			return nil, fmt.Errorf("批量租户名存在重复: %q 与 %q", prev, tn)
		}
		seen[low] = tn
		out = append(out, tn)
	}
	return out, nil
}

// AllocateBatchPrimaryZones assigns primary zones for a batch of count tenants.
// Single-zone clusters bypass balancing and reuse the single zone for every tenant;
// multi-zone clusters dynamically balance across the top two primary zones based on initialCounts.
func AllocateBatchPrimaryZones(zones []string, initialCounts map[string]int, selectedPrimaryZone string, count int) []string {
	if count <= 0 {
		return nil
	}
	if len(zones) <= 1 {
		single := strings.TrimSpace(selectedPrimaryZone)
		if single == "" && len(zones) == 1 {
			single = zones[0]
		}
		out := make([]string, count)
		for i := range out {
			out[i] = single
		}
		return out
	}
	if count == 1 {
		return []string{strings.TrimSpace(selectedPrimaryZone)}
	}

	sorted := append([]string(nil), zones...)
	sort.Strings(sorted)
	z1, z2 := sorted[0], sorted[1]
	counts := make(map[string]int, len(zones))
	for _, z := range zones {
		counts[z] = initialCounts[z]
	}

	includeRest := len(sorted) >= 3 && len(strings.Split(strings.TrimSpace(selectedPrimaryZone), ";")) >= 3
	restSuffix := ""
	if includeRest {
		restSuffix = ";" + strings.Join(sorted[2:], ";")
	}

	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		var pz string
		if i == 0 && strings.TrimSpace(selectedPrimaryZone) != "" {
			pz = strings.TrimSpace(selectedPrimaryZone)
		} else if counts[z1] <= counts[z2] {
			pz = fmt.Sprintf("%s;%s%s", z1, z2, restSuffix)
		} else {
			pz = fmt.Sprintf("%s;%s%s", z2, z1, restSuffix)
		}
		first := strings.TrimSpace(strings.Split(pz, ";")[0])
		if first != "" {
			counts[first]++
		}
		out = append(out, pz)
	}
	return out
}

// ExpandTenantTemplateNames substitutes {tenant} placeholders for a specific tenant name,
// preserving fixed names as-is and optionally upper-casing for Oracle mode.
func ExpandTenantTemplateNames(templates []string, tenantName string, upper bool) []string {
	seen := make(map[string]bool, len(templates))
	var out []string
	for _, raw := range templates {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		s = strings.ReplaceAll(s, "{tenant}", tenantName)
		if upper {
			s = strings.ToUpper(s)
		}
		low := strings.ToLower(s)
		if seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, s)
	}
	return out
}
