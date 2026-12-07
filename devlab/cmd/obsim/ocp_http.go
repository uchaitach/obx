package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

func (s *SimState) NewHTTPHandler() http.Handler {
	mux := http.NewServeMux()
	// Simulation control endpoints
	mux.HandleFunc("/_sim/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSONResp(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/_sim/add-tenant", s.handleSimAddTenant)
	mux.HandleFunc("/_sim/change-tenant", s.handleSimChangeTenant)
	mux.HandleFunc("/_sim/add-user", s.handleSimAddUser)
	mux.HandleFunc("/_sim/inject-param-fail", s.handleSimInjectParamFail)
	mux.HandleFunc("/_sim/reset-locks", func(w http.ResponseWriter, r *http.Request) {
		s.ResetLocks()
		writeJSONResp(w, http.StatusOK, map[string]string{"status": "locks_reset"})
	})

	// Authenticated OCP 4.x REST APIs
	mux.HandleFunc("/api/v2/ob/clusters", s.withOCPAuth(s.handleOCPClusters))
	mux.HandleFunc("/api/v2/ob/clusters/", s.withOCPAuth(s.handleOCPClusterSubroute))
	mux.HandleFunc("/api/v2/ob/unitSpecs", s.withOCPAuth(s.handleOCPUnitSpecs))
	mux.HandleFunc("/api/v2/tasks/instances/", s.withOCPAuth(s.handleOCPTaskInstance))
	mux.HandleFunc("/api/v2/obproxy/clusters", s.withOCPAuth(s.handleOCPOBProxyClusters))
	mux.HandleFunc("/api/v2/profiles/me", s.withOCPAuth(s.handleOCPProfileMe))
	return mux
}

func (s *SimState) handleOCPProfileMe(w http.ResponseWriter, r *http.Request) {
	role, _ := r.Context().Value(ocpRoleCtxKey{}).(string)
	roles := []map[string]any{
		{"name": "OB_CLUSTER_VIEWER"},
		{"name": "TENANT_VIEWER"},
	}
	username := s.AK
	if role == "admin" {
		username = s.AdminAK
		roles = []map[string]any{
			{"name": "CLUSTER_MANAGER"},
			{"name": "TENANT_MANAGER"},
		}
	}
	writeJSONResp(w, http.StatusOK, map[string]any{
		"successful": true,
		"status":     200,
		"data": map[string]any{
			"username": username,
			"roles":    roles,
		},
	})
}

type ocpRoleCtxKey struct{}

func (s *SimState) withOCPAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if strings.HasPrefix(authHdr, "Basic ") {
			u, p, ok := r.BasicAuth()
			if ok && u == s.BasicU && p == s.BasicP {
				next(w, r.WithContext(context.WithValue(r.Context(), ocpRoleCtxKey{}, "admin")))
				return
			}
			if ok && u == s.BasicROU && p == s.BasicROP {
				next(w, r.WithContext(context.WithValue(r.Context(), ocpRoleCtxKey{}, "readonly")))
				return
			}
			writeJSONResp(w, http.StatusUnauthorized, map[string]any{"successful": false, "status": 401, "error": map[string]any{"code": 401, "message": "invalid basic auth"}})
			return
		}
		if strings.HasPrefix(authHdr, "OCP-ACCESS-KEY-HMACSHA1 ") {
			cred := strings.TrimPrefix(authHdr, "OCP-ACCESS-KEY-HMACSHA1 ")
			parts := strings.SplitN(cred, ":", 2)
			if len(parts) != 2 {
				writeJSONResp(w, http.StatusUnauthorized, map[string]any{"successful": false, "status": 401, "error": map[string]any{"code": 401, "message": "unknown access key"}})
				return
			}
			var sk, role string
			switch parts[0] {
			case s.AK:
				sk = s.SK
				role = "readonly"
			case s.AdminAK:
				sk = s.AdminSK
				role = "admin"
			default:
				writeJSONResp(w, http.StatusUnauthorized, map[string]any{"successful": false, "status": 401, "error": map[string]any{"code": 401, "message": "unknown access key"}})
				return
			}
			cq := simCanonicalQuery(r.URL.RawQuery)
			msg := strings.Join([]string{
				strings.ToUpper(r.Method),
				r.Header.Get("Content-MD5"),
				r.Header.Get("Content-Type"),
				r.Header.Get("Date"),
				r.Host,
				"",
				r.URL.Path + cq,
			}, "\n")
			mac := hmac.New(sha1.New, []byte(sk))
			_, _ = mac.Write([]byte(msg))
			expectedSig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
			if parts[1] != expectedSig {
				writeJSONResp(w, http.StatusUnauthorized, map[string]any{"successful": false, "status": 401, "error": map[string]any{"code": 401, "message": "HMAC-SHA1 signature mismatch"}})
				return
			}
			next(w, r.WithContext(context.WithValue(r.Context(), ocpRoleCtxKey{}, role)))
			return
		}
		writeJSONResp(w, http.StatusUnauthorized, map[string]any{"successful": false, "status": 401, "error": map[string]any{"code": 401, "message": "missing Authorization header"}})
	}
}

func simCanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil || len(vals) == 0 {
		return ""
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vlist := append([]string(nil), vals[k]...)
		sort.Strings(vlist)
		joined := strings.Join(vlist, ",")
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(joined))
	}
	return "?" + strings.Join(parts, "&")
}

func (s *SimState) handleOCPClusters(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var contents []map[string]any
	names := make([]string, 0, len(s.Clusters))
	for n := range s.Clusters {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := s.Clusters[n]
		bizCount := 0
		for tname := range c.Tenants {
			if tname != "sys" {
				bizCount++
			}
		}
		contents = append(contents, map[string]any{
			"id":          c.OCPClusterID,
			"name":        c.ClusterName,
			"obClusterId": c.OBClusterID,
			"obVersion":   c.OBVersion,
			"status":      c.Status,
			"type":        c.ClusterType,
			"tenantCount": bizCount,
			"rootServers": []map[string]any{{"address": c.OBProxyHost, "role": "LEADER", "sql_port": c.OBProxyPort}},
		})
	}
	writeJSONResp(w, http.StatusOK, map[string]any{
		"successful": true,
		"status":     200,
		"data":       map[string]any{"contents": contents},
	})
}

func (s *SimState) handleOCPOBProxyClusters(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var links []map[string]any
	var host string
	var port int
	for _, c := range s.Clusters {
		host = c.OBProxyHost
		port = c.OBProxyPort
		links = append(links, map[string]any{
			"clusterId":   c.OCPClusterID,
			"clusterName": c.ClusterName,
			"obClusterId": c.OBClusterID,
		})
	}
	contents := []map[string]any{
		{
			"id":      1,
			"name":    "obproxy_lab",
			"address": host,
			"port":    port,
			"obLinks": links,
			"obproxies": []map[string]any{
				{"id": 1, "ip": host, "sqlPort": port, "status": "RUNNING"},
			},
		},
	}
	writeJSONResp(w, http.StatusOK, map[string]any{
		"successful": true,
		"status":     200,
		"data":       map[string]any{"contents": contents},
	})
}

func (s *SimState) handleOCPUnitSpecs(w http.ResponseWriter, r *http.Request) {
	contents := []map[string]any{
		{"name": "2C8G", "minCpuCoreCount": 2, "maxCpuCoreCount": 2, "minMemorySize": 8, "maxMemorySize": 8, "type": "CUSTOM"},
		{"name": "4C16G", "minCpuCoreCount": 4, "maxCpuCoreCount": 4, "minMemorySize": 16, "maxMemorySize": 16, "type": "CUSTOM"},
		{"name": "8C32G", "minCpuCoreCount": 8, "maxCpuCoreCount": 8, "minMemorySize": 32, "maxMemorySize": 32, "type": "CUSTOM"},
		{"name": "16C64G", "minCpuCoreCount": 16, "maxCpuCoreCount": 16, "minMemorySize": 64, "maxMemorySize": 64, "type": "CUSTOM"},
	}
	writeJSONResp(w, http.StatusOK, map[string]any{
		"successful": true,
		"status":     200,
		"data":       map[string]any{"contents": contents},
	})
}

func (s *SimState) handleOCPTaskInstance(w http.ResponseWriter, r *http.Request) {
	idStr := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v2/tasks/instances/"), "/")
	tid, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"successful": false, "status": 400})
		return
	}
	s.mu.RLock()
	st, ok := s.Tasks[tid]
	s.mu.RUnlock()
	if !ok {
		writeJSONResp(w, http.StatusNotFound, map[string]any{"successful": false, "status": 404})
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]any{
		"successful": true,
		"status":     200,
		"data":       map[string]any{"id": tid, "name": "Create tenant", "status": st},
	})
}

func (s *SimState) handleOCPClusterSubroute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v2/ob/clusters/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	cid, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"successful": false, "status": 400})
		return
	}

	// GET /api/v2/ob/clusters/{id} -> cluster detail with zones
	if len(parts) == 1 && r.Method == http.MethodGet {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var target *SimCluster
		for _, c := range s.Clusters {
			if c.OCPClusterID == cid {
				target = c
				break
			}
		}
		if target == nil {
			writeJSONResp(w, http.StatusNotFound, map[string]any{"successful": false, "status": 404})
			return
		}
		var zList []map[string]any
		for _, zn := range target.Zones {
			zList = append(zList, map[string]any{
				"name": zn, "regionName": "lab", "idcName": zn, "status": "RUNNING",
				"servers": []map[string]any{{"id": 1}},
			})
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"successful": true,
			"status":     200,
			"data": map[string]any{
				"id":          target.OCPClusterID,
				"name":        target.ClusterName,
				"obClusterId": target.OBClusterID,
				"obVersion":   target.OBVersion,
				"status":      target.Status,
				"zones":       zList,
			},
		})
		return
	}

	// POST /api/v2/ob/clusters/{id}/tenants/createTenant -> New tenant creation API (OCP 4.3.5+)
	if len(parts) == 3 && parts[1] == "tenants" && parts[2] == "createTenant" && r.Method == http.MethodPost {
		s.handleOCPCreateTenant(w, r, cid)
		return
	}

	if len(parts) != 2 || parts[1] != "tenants" {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	// Deprecated POST /api/v2/ob/clusters/{id}/tenants -> Simulate OBE22101 rejection
	if r.Method == http.MethodPost {
		s.mu.RLock()
		obVer := "unknown"
		for _, c := range s.Clusters {
			if c.OCPClusterID == cid {
				obVer = c.OBVersion
				break
			}
		}
		s.mu.RUnlock()
		writeJSONResp(w, http.StatusBadRequest, map[string]any{
			"successful": false,
			"status":     400,
			"error": map[string]any{
				"code":    "OBE22101",
				"message": fmt.Sprintf("当前接口不支持创建 %s 版本的租户，请使用新版创建租户接口", obVer),
			},
		})
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	var target *SimCluster
	for _, c := range s.Clusters {
		if c.OCPClusterID == cid {
			target = c
			break
		}
	}
	if target == nil {
		writeJSONResp(w, http.StatusNotFound, map[string]any{"successful": false, "status": 404})
		return
	}

	names := make([]string, 0, len(target.Tenants))
	for tn := range target.Tenants {
		names = append(names, tn)
	}
	sort.Strings(names)

	const maxPageSize = 5 // Force multi-page inventory in the lab.
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	page = max(page, 1)
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if size <= 0 || size > maxPageSize {
		size = maxPageSize
	}
	total := len(names)
	pages := (total + size - 1) / size
	if page > pages {
		names = nil
	} else {
		start := (page - 1) * size
		names = names[start:min(start+size, total)]
	}
	contents := make([]map[string]any, 0, len(names))
	for _, tn := range names {
		t := target.Tenants[tn]
		contents = append(contents, map[string]any{
			"id":           t.ID,
			"obTenantId":   t.OBTenantID,
			"inRecyclebin": t.InRecycleBin,
			"name":         t.TenantName,
			"clusterId":    target.OCPClusterID,
			"clusterName":  target.ClusterName,
			"mode":         strings.ToUpper(t.CompatMode),
			"status":       t.Status,
			"primaryZone":  t.PrimaryZone,
			"obVersion":    target.OBVersion,
		})
	}
	writeJSONResp(w, http.StatusOK, map[string]any{
		"successful": true,
		"status":     200,
		"data":       map[string]any{"contents": contents, "page": map[string]int{"totalPages": pages, "totalElements": total, "number": page}},
	})
}

func (s *SimState) handleOCPCreateTenant(w http.ResponseWriter, r *http.Request, cid int64) {
	role, _ := r.Context().Value(ocpRoleCtxKey{}).(string)
	if role != "admin" {
		writeJSONResp(w, http.StatusForbidden, map[string]any{
			"successful": false,
			"status":     403,
			"error":      map[string]any{"code": 403, "message": "insufficient privileges: tenant admin required"},
		})
		return
	}
	var req struct {
		Name         string `json:"name"`
		Mode         string `json:"mode"`
		Charset      string `json:"charset"`
		Collation    string `json:"collation"`
		PrimaryZone  string `json:"primaryZone"`
		Whitelist    string `json:"whitelist"`
		RootPassword string `json:"rootPassword"`
		LoadType     string `json:"loadType"`
		Zones        []struct {
			Name         string `json:"name"`
			ReplicaType  string `json:"replicaType"`
			ResourcePool struct {
				UnitSpecName string `json:"unitSpecName"`
				UnitCount    int    `json:"unitCount"`
			} `json:"resourcePool"`
		} `json:"zones"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"successful": false, "status": 400, "error": map[string]any{"code": 400, "message": err.Error()}})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var target *SimCluster
	for _, c := range s.Clusters {
		if c.OCPClusterID == cid {
			target = c
			break
		}
	}
	if target == nil {
		writeJSONResp(w, http.StatusNotFound, map[string]any{"successful": false, "status": 404})
		return
	}
	if strings.Contains(req.PrimaryZone, ",") || strings.EqualFold(req.PrimaryZone, "RANDOM") {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"successful": false, "status": 400, "error": map[string]any{"code": 400, "message": "invalid primaryZone: comma or RANDOM rejected"}})
		return
	}
	// Strictly reject loadType on OB < 4.2.5.0 and validate allowed enum values
	if req.LoadType != "" {
		if !simVersionAtLeast425(target.OBVersion) {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"successful": false, "status": 400, "error": map[string]any{"code": 400, "message": fmt.Sprintf("loadType %q not supported on OB %s", req.LoadType, target.OBVersion)}})
			return
		}
		switch req.LoadType {
		case "EXPRESS_OLTP", "COMPLEX_OLTP", "HTAP", "OLAP", "KV":
		default:
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"successful": false, "status": 400, "error": map[string]any{"code": 400, "message": fmt.Sprintf("invalid loadType %q", req.LoadType)}})
			return
		}
	}
	if strings.EqualFold(req.Mode, "ORACLE") && strings.TrimSpace(req.Collation) != "" {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"successful": false, "status": 400, "error": map[string]any{"code": 400, "message": fmt.Sprintf("collation %q not supported in ORACLE mode", req.Collation)}})
		return
	}
	if _, exists := target.Tenants[req.Name]; exists {
		writeJSONResp(w, http.StatusConflict, map[string]any{"successful": false, "status": 409, "error": map[string]any{"code": 409, "message": "tenant already exists"}})
		return
	}

	mode := strings.ToLower(req.Mode)
	if mode != "oracle" {
		mode = "mysql"
	}
	s.addBizTenant(target, req.Name, mode, 5, req.RootPassword, nil)
	target.Tenants[req.Name].PrimaryZone = req.PrimaryZone

	taskID := s.NextTaskID
	s.NextTaskID++
	s.Tasks[taskID] = "SUCCESSFUL"

	writeJSONResp(w, http.StatusOK, map[string]any{
		"successful": true,
		"status":     200,
		"data":       map[string]any{"id": taskID, "name": "Create tenant", "status": "RUNNING"},
	})
}

func simVersionAtLeast425(obVersion string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(obVersion), "v")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	var maj, min, patch int
	if n, _ := fmt.Sscanf(parts[0], "%d", &maj); n != 1 {
		return false
	}
	if n, _ := fmt.Sscanf(parts[1], "%d", &min); n != 1 {
		return false
	}
	if len(parts) >= 3 {
		if n, _ := fmt.Sscanf(parts[2], "%d", &patch); n != 1 {
			return false
		}
	}
	return maj > 4 || (maj == 4 && min > 2) || (maj == 4 && min == 2 && patch >= 5)
}

func (s *SimState) handleSimInjectParamFail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Match string `json:"match"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	s.FailNextParamSub = req.Match
	s.mu.Unlock()
	writeJSONResp(w, http.StatusOK, map[string]string{"status": "armed", "match": req.Match})
}

func (s *SimState) handleSimAddTenant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ClusterName string `json:"cluster_name"`
		TenantName  string `json:"tenant_name"`
		CompatMode  string `json:"compat_mode"`
		AdminPwd    string `json:"admin_password"`
		ROUser      string `json:"ro_user"`
		ROPwd       string `json:"ro_password"`
		BizUser     string `json:"biz_user"`
		BizPwd      string `json:"biz_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.AddTenantDynamic(req.ClusterName, req.TenantName, req.CompatMode, req.AdminPwd, req.ROUser, req.ROPwd, req.BizUser, req.BizPwd); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]string{"status": "added", "tenant": fmt.Sprintf("%s/%s", req.ClusterName, req.TenantName)})
}

func (s *SimState) handleSimChangeTenant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Cluster string `json:"cluster_name"`
		Tenant  string `json:"tenant_name"`
		NewName string `json:"new_name"`
		Status  string `json:"status"`
		Recycle *bool  `json:"in_recyclebin"`
		Delete  bool   `json:"delete"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Tenant == "" || strings.EqualFold(req.Tenant, "sys") || strings.EqualFold(req.NewName, "sys") {
		writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "business tenant required"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cluster := s.Clusters[req.Cluster]
	if cluster == nil || cluster.Tenants[req.Tenant] == nil {
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "tenant not found"})
		return
	}
	if req.NewName != "" && req.NewName != req.Tenant && cluster.Tenants[req.NewName] != nil {
		writeJSONResp(w, http.StatusConflict, map[string]string{"error": "target tenant name already exists"})
		return
	}
	t := *cluster.Tenants[req.Tenant]
	delete(cluster.Tenants, req.Tenant)
	if !req.Delete {
		if req.NewName != "" {
			t.TenantName = req.NewName
		}
		if req.Status != "" {
			t.Status = strings.ToUpper(req.Status)
		}
		if req.Recycle != nil {
			t.InRecycleBin = *req.Recycle
		}
		cluster.Tenants[t.TenantName] = &t
	}
	writeJSONResp(w, http.StatusOK, map[string]any{"obTenantId": t.OBTenantID, "id": t.ID})
}

func (s *SimState) handleSimAddUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ClusterName string `json:"cluster_name"`
		TenantName  string `json:"tenant_name"`
		Username    string `json:"username"`
		Password    string `json:"password"`
		Role        string `json:"role"`
		Grants      string `json:"grants"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.AddUserDynamic(req.ClusterName, req.TenantName, req.Username, req.Password, req.Role, req.Grants); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSONResp(w, http.StatusOK, map[string]string{"status": "added", "user": req.Username})
}

func writeJSONResp(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
