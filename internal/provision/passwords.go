package provision

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"obtool/internal/ocp"
	"obtool/internal/protocol"
)

const (
	pwdUpper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	pwdLower  = "abcdefghijkmnopqrstuvwxyz"
	pwdDigits = "23456789"
	// Safe special chars strictly excluding @ # ' " $ ` \ and whitespace
	pwdSymbols = "!%^&*()-_=+[]{}|:,.?"
)

// GenerateStrongPassword creates a crypto-random password avoiding OB connection & shell metacharacters.
func GenerateStrongPassword(length int) (string, error) {
	if length < 12 {
		length = 18
	}
	all := pwdUpper + pwdLower + pwdDigits + pwdSymbols
	buf := make([]byte, length)

	// Guarantee at least one character from each class
	classes := []string{pwdUpper, pwdLower, pwdDigits, pwdSymbols}
	for i, cls := range classes {
		ch, err := randChar(cls)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	for i := len(classes); i < length; i++ {
		ch, err := randChar(all)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	// Fisher-Yates shuffle
	for i := length - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := int(jBig.Int64())
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf), nil
}

func randChar(charset string) (byte, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
	if err != nil {
		return 0, err
	}
	return charset[n.Int64()], nil
}

// SupportsLoadType reports whether the given OB version supports OCP/OB 4.2.5.0+ loadType parameter.
func SupportsLoadType(obVersion string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(obVersion), "v")
	if v == "" {
		return false
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	parseNum := func(s string) (int, bool) {
		var digits strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				break
			}
			digits.WriteByte(s[i])
		}
		if digits.Len() == 0 {
			return 0, false
		}
		n, err := strconv.Atoi(digits.String())
		return n, err == nil
	}
	maj, ok1 := parseNum(parts[0])
	min, ok2 := parseNum(parts[1])
	if !ok1 || !ok2 {
		return false
	}
	patch := 0
	if len(parts) >= 3 {
		p, ok3 := parseNum(parts[2])
		if !ok3 {
			return false
		}
		patch = p
	}
	return maj > 4 || (maj == 4 && min > 2) || (maj == 4 && min == 2 && patch >= 5)
}

// RecommendPrimaryZones computes balanced semicolon-separated Primary Zone candidates.
// Balancing is strictly based on business tenant count between the first two primary zones
// (e.g. zone1 and zone2), excluding zone3 from top-priority balancing.
func RecommendPrimaryZones(zones []string, existingTenants []ocp.TenantItem) ([]protocol.PrimaryZoneOption, map[string]int) {
	counts := make(map[string]int, len(zones))
	for _, z := range zones {
		counts[z] = 0
	}
	for _, t := range existingTenants {
		if strings.EqualFold(t.Name, "sys") {
			continue
		}
		pz := strings.TrimSpace(t.PrimaryZone)
		if pz == "" || strings.EqualFold(pz, "RANDOM") {
			continue
		}
		first := strings.Split(pz, ";")[0]
		first = strings.TrimSpace(strings.Split(first, ",")[0])
		if first != "" {
			counts[first]++
		}
	}

	if len(zones) == 0 {
		return nil, counts
	}
	if len(zones) == 1 {
		return []protocol.PrimaryZoneOption{
			{PrimaryZone: zones[0], Recommended: true, Reason: fmt.Sprintf("单 Zone 集群 (当前 %d 个业务租户)", counts[zones[0]])},
		}, counts
	}

	// Pick the first two primary-bearing zones (e.g. zone1, zone2), sorted lexicographically for stability.
	sorted := append([]string(nil), zones...)
	sort.Strings(sorted)
	z1, z2 := sorted[0], sorted[1]
	c1, c2 := counts[z1], counts[z2]

	opt12 := fmt.Sprintf("%s;%s", z1, z2)
	opt21 := fmt.Sprintf("%s;%s", z2, z1)
	statDesc := fmt.Sprintf("当前分布: %s开头 %d个 / %s开头 %d个", z1, c1, z2, c2)

	var opts []protocol.PrimaryZoneOption
	if c1 <= c2 {
		opts = append(opts,
			protocol.PrimaryZoneOption{PrimaryZone: opt12, Recommended: true, Reason: "推荐均衡 · " + statDesc},
			protocol.PrimaryZoneOption{PrimaryZone: opt21, Recommended: false, Reason: "备选反转 · " + statDesc},
		)
	} else {
		opts = append(opts,
			protocol.PrimaryZoneOption{PrimaryZone: opt21, Recommended: true, Reason: "推荐均衡 · " + statDesc},
			protocol.PrimaryZoneOption{PrimaryZone: opt12, Recommended: false, Reason: "备选反转 · " + statDesc},
		)
	}

	if len(sorted) >= 3 {
		rest := strings.Join(sorted[2:], ";")
		if c1 <= c2 {
			opts = append(opts,
				protocol.PrimaryZoneOption{PrimaryZone: fmt.Sprintf("%s;%s;%s", z1, z2, rest), Reason: "全 Zone 级联备选"},
				protocol.PrimaryZoneOption{PrimaryZone: fmt.Sprintf("%s;%s;%s", z2, z1, rest), Reason: "全 Zone 级联备选"},
			)
		} else {
			opts = append(opts,
				protocol.PrimaryZoneOption{PrimaryZone: fmt.Sprintf("%s;%s;%s", z2, z1, rest), Reason: "全 Zone 级联备选"},
				protocol.PrimaryZoneOption{PrimaryZone: fmt.Sprintf("%s;%s;%s", z1, z2, rest), Reason: "全 Zone 级联备选"},
			)
		}
	}
	return opts, counts
}
