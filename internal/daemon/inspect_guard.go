package daemon

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"obtool/internal/protocol"
)

const (
	defaultInspectCacheTTL          = 10 * time.Second
	maxInspectConcurrencyPerCluster = 2
	maxInspectCacheEntries          = 256
)

type inspectCacheEntry struct {
	scenarioKey string
	storedAt    time.Time
	resp        protocol.InspectRunResp
}

// inspectGuard provides production anti-impact protection for obx inspect:
// 1. Short-term snapshot debounce cache (default 10s, isolated by role + target + scenario + params)
// 2. Per-cluster concurrent inspect execution cap (default 2)
type inspectGuard struct {
	mu               sync.Mutex
	cacheTTL         time.Duration
	maxPerCluster    int
	globalGen        uint64
	scenarioGen      map[string]uint64
	cache            map[string]inspectCacheEntry
	inFlightClusters map[string]int
}

func newInspectGuard() *inspectGuard {
	return &inspectGuard{
		cacheTTL:         defaultInspectCacheTTL,
		maxPerCluster:    maxInspectConcurrencyPerCluster,
		scenarioGen:      make(map[string]uint64),
		cache:            make(map[string]inspectCacheEntry),
		inFlightClusters: make(map[string]int),
	}
}

// SnapshotGen captures the current invalidation generations before running a scenario so
// concurrent scenario/policy updates prevent stale in-flight write-back into the cache.
func (g *inspectGuard) SnapshotGen(scenarioKey string) (uint64, uint64) {
	if g == nil {
		return 0, 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.globalGen, g.scenarioGen[scenarioKey]
}

func buildInspectCacheKey(role, scenarioKey, clusterName, tenantName string, timeoutSec int, params map[string]string) string {
	var sb strings.Builder
	sb.WriteString(strings.ToLower(strings.TrimSpace(role)))
	sb.WriteByte('|')
	sb.WriteString(strings.TrimSpace(scenarioKey))
	sb.WriteByte('|')
	sb.WriteString(strings.ToLower(strings.TrimSpace(clusterName)))
	sb.WriteByte('|')
	sb.WriteString(strings.ToLower(strings.TrimSpace(tenantName)))
	sb.WriteByte('|')
	sb.WriteString(fmt.Sprintf("to=%d", timeoutSec))
	if len(params) > 0 {
		keys := make([]string, 0, len(params))
		for k := range params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sb.WriteByte('|')
			sb.WriteString(k)
			sb.WriteByte('=')
			sb.WriteString(params[k])
		}
	}
	return sb.String()
}

func cloneInspectRunResp(src protocol.InspectRunResp) protocol.InspectRunResp {
	dst := src
	if len(src.Summary) > 0 {
		dst.Summary = append([]protocol.InspectKV(nil), src.Summary...)
	}
	if len(src.HealthChecks) > 0 {
		dst.HealthChecks = append([]protocol.InspectHealthCheck(nil), src.HealthChecks...)
	}
	if len(src.Sections) > 0 {
		dst.Sections = append([]protocol.InspectTextSection(nil), src.Sections...)
	}
	if len(src.Warnings) > 0 {
		dst.Warnings = append([]string(nil), src.Warnings...)
	}
	if len(src.Tables) > 0 {
		dst.Tables = make([]protocol.InspectTable, len(src.Tables))
		for i, t := range src.Tables {
			tc := t
			if len(t.Columns) > 0 {
				tc.Columns = append([]string(nil), t.Columns...)
			}
			if len(t.Align) > 0 {
				tc.Align = append([]string(nil), t.Align...)
			}
			if len(t.Rows) > 0 {
				tc.Rows = make([][]string, len(t.Rows))
				for ri, r := range t.Rows {
					tc.Rows[ri] = append([]string(nil), r...)
				}
			}
			dst.Tables[i] = tc
		}
	}
	return dst
}

func (g *inspectGuard) GetCached(key string) (*protocol.InspectRunResp, bool) {
	if g == nil || g.cacheTTL <= 0 || key == "" {
		return nil, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ent, ok := g.cache[key]
	if !ok {
		return nil, false
	}
	age := time.Since(ent.storedAt)
	if age >= g.cacheTTL {
		delete(g.cache, key)
		return nil, false
	}
	cp := cloneInspectRunResp(ent.resp)
	cp.Cached = true
	cp.CacheAgeSeconds = int(age.Seconds())
	return &cp, true
}

func (g *inspectGuard) PutCached(key, scenarioKey string, snapGlobal, snapSc uint64, resp *protocol.InspectRunResp) {
	if g == nil || g.cacheTTL <= 0 || key == "" || resp == nil {
		return
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	// Guard against stale in-flight write-back after concurrent scenario/policy invalidation.
	if g.globalGen != snapGlobal || g.scenarioGen[scenarioKey] != snapSc {
		return
	}
	if len(g.cache) >= maxInspectCacheEntries {
		for k, ent := range g.cache {
			if now.Sub(ent.storedAt) >= g.cacheTTL {
				delete(g.cache, k)
			}
		}
		// If still full, evict oldest entry.
		if len(g.cache) >= maxInspectCacheEntries {
			var oldestKey string
			var oldestTime time.Time
			for k, ent := range g.cache {
				if oldestKey == "" || ent.storedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = ent.storedAt
				}
			}
			if oldestKey != "" {
				delete(g.cache, oldestKey)
			}
		}
	}
	stored := cloneInspectRunResp(*resp)
	stored.Cached = false
	stored.CacheAgeSeconds = 0
	g.cache[key] = inspectCacheEntry{
		scenarioKey: scenarioKey,
		storedAt:    now,
		resp:        stored,
	}
}

func (g *inspectGuard) InvalidateScenario(scenarioKey string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if scenarioKey == "" {
		g.globalGen++
	} else {
		g.scenarioGen[scenarioKey]++
	}
	for k, ent := range g.cache {
		if scenarioKey == "" || ent.scenarioKey == scenarioKey {
			delete(g.cache, k)
		}
	}
}

func (g *inspectGuard) ClearCache() {
	g.InvalidateScenario("")
}

// AcquireClusterSlot enforces per-cluster concurrency cap for inspect executions.
func (g *inspectGuard) AcquireClusterSlot(clusterName string) (func(), int, bool) {
	if g == nil || g.maxPerCluster <= 0 {
		return func() {}, 0, true
	}
	ck := strings.ToLower(strings.TrimSpace(clusterName))
	g.mu.Lock()
	cur := g.inFlightClusters[ck]
	if cur >= g.maxPerCluster {
		g.mu.Unlock()
		return nil, cur, false
	}
	g.inFlightClusters[ck] = cur + 1
	g.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			g.mu.Lock()
			if g.inFlightClusters[ck] <= 1 {
				delete(g.inFlightClusters, ck)
			} else {
				g.inFlightClusters[ck]--
			}
			g.mu.Unlock()
		})
	}
	return release, cur + 1, true
}
