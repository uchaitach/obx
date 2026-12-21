package daemon

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"obtool/internal/protocol"
)

const (
	defaultInspectCacheTTL          = 10 * time.Second
	prodForceRefreshMinCooldown     = 5 * time.Second
	testForceRefreshMinCooldown     = 2 * time.Second
	prodUserClusterRateLimit        = 12
	userClusterRateWindow           = 60 * time.Second
	maxInspectConcurrencyPerCluster = 2
	maxInspectCacheEntries          = 256
	maxRateLimitBuckets             = 512
)

type inspectCacheEntry struct {
	scenarioKey string
	storedAt    time.Time
	resp        protocol.InspectRunResp
}

// inspectGuard provides production anti-impact protection for obx inspect:
// 1. Short-term snapshot debounce cache (default 10s, isolated by role + target + scenario + params)
// 2. Explicit force-refresh minimum cooldown (prod 5s / test 2s) so holding 'r' cannot hammer DB
// 3. Per-user + per-cluster sliding 1-minute rate limit for real DB executions in prod (12/min; cache hits excluded)
// 4. Per-cluster concurrent inspect execution cap (default 2)
type inspectGuard struct {
	mu               sync.Mutex
	nowFn            func() time.Time
	cacheTTL         time.Duration
	maxPerCluster    int
	globalGen        uint64
	scenarioGen      map[string]uint64
	cache            map[string]inspectCacheEntry
	inFlightClusters map[string]int
	userClusterHits  map[string][]time.Time
}

func newInspectGuard() *inspectGuard {
	return &inspectGuard{
		nowFn:            time.Now,
		cacheTTL:         defaultInspectCacheTTL,
		maxPerCluster:    maxInspectConcurrencyPerCluster,
		scenarioGen:      make(map[string]uint64),
		cache:            make(map[string]inspectCacheEntry),
		inFlightClusters: make(map[string]int),
		userClusterHits:  make(map[string][]time.Time),
	}
}

func (g *inspectGuard) now() time.Time {
	if g != nil && g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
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
	return g.GetCachedWithCooldown(key, false, 0)
}

// GetCachedWithCooldown returns a cached snapshot when within cacheTTL.
// When forceRefresh is true, the cache is bypassed once age >= minCooldown;
// if age < minCooldown, the cached snapshot is returned with RefreshCooldownSeconds populated.
func (g *inspectGuard) GetCachedWithCooldown(key string, forceRefresh bool, minCooldown time.Duration) (*protocol.InspectRunResp, bool) {
	if g == nil || g.cacheTTL <= 0 || key == "" {
		return nil, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	ent, ok := g.cache[key]
	if !ok {
		return nil, false
	}
	age := now.Sub(ent.storedAt)
	if age < 0 {
		age = 0
	}
	if age >= g.cacheTTL {
		delete(g.cache, key)
		return nil, false
	}
	if forceRefresh {
		if minCooldown <= 0 || age >= minCooldown {
			return nil, false
		}
		remainSec := int(math.Ceil((minCooldown - age).Seconds()))
		if remainSec < 1 {
			remainSec = 1
		}
		cp := cloneInspectRunResp(ent.resp)
		cp.Cached = true
		cp.CacheAgeSeconds = int(age.Seconds())
		cp.RefreshCooldownSeconds = remainSec
		return &cp, true
	}
	cp := cloneInspectRunResp(ent.resp)
	cp.Cached = true
	cp.CacheAgeSeconds = int(age.Seconds())
	cp.RefreshCooldownSeconds = 0
	return &cp, true
}

func (g *inspectGuard) PutCached(key, scenarioKey string, snapGlobal, snapSc uint64, resp *protocol.InspectRunResp) {
	if g == nil || g.cacheTTL <= 0 || key == "" || resp == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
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
	stored.RefreshCooldownSeconds = 0
	g.cache[key] = inspectCacheEntry{
		scenarioKey: scenarioKey,
		storedAt:    now,
		resp:        stored,
	}
}

// CheckAndRecordUserClusterRun enforces a sliding-window rate limit per (osUser, clusterName)
// for real DB-hitting inspect runs (cache hits never call this method).
func (g *inspectGuard) CheckAndRecordUserClusterRun(osUser, clusterName string, limit int, window time.Duration) (bool, int) {
	if g == nil || limit <= 0 || window <= 0 {
		return true, 0
	}
	bucketKey := strings.ToLower(strings.TrimSpace(osUser)) + "|" + strings.ToLower(strings.TrimSpace(clusterName))

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	cutoff := now.Add(-window)

	if len(g.userClusterHits) >= maxRateLimitBuckets {
		for k, ts := range g.userClusterHits {
			kept := ts[:0]
			for _, t := range ts {
				if t.After(cutoff) {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(g.userClusterHits, k)
			} else {
				g.userClusterHits[k] = kept
			}
		}
		// Strictly bound map memory when all buckets are active within the window by evicting the stalest bucket.
		if _, exists := g.userClusterHits[bucketKey]; !exists && len(g.userClusterHits) >= maxRateLimitBuckets {
			var oldestKey string
			var oldestLatest time.Time
			for k, ts := range g.userClusterHits {
				latest := ts[len(ts)-1]
				if oldestKey == "" || latest.Before(oldestLatest) {
					oldestKey = k
					oldestLatest = latest
				}
			}
			if oldestKey != "" {
				delete(g.userClusterHits, oldestKey)
			}
		}
	}

	hits := g.userClusterHits[bucketKey]
	kept := hits[:0]
	for _, t := range hits {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		g.userClusterHits[bucketKey] = kept
		oldest := kept[0]
		retryAfter := int(math.Ceil(oldest.Add(window).Sub(now).Seconds()))
		maxRetry := int(math.Ceil(window.Seconds()))
		if retryAfter < 1 {
			retryAfter = 1
		}
		if retryAfter > maxRetry {
			retryAfter = maxRetry
		}
		return false, retryAfter
	}
	kept = append(kept, now)
	g.userClusterHits[bucketKey] = kept
	return true, 0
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
