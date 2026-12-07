package main

import (
	"fmt"
	"strings"
	"sync"
)

type SimUser struct {
	Username         string
	Password         string
	Role             string
	PrivilegeSummary string
	FailCount        int
	Locked           bool
}

type SimTenant struct {
	OBTenantID       int64
	Status           string
	InRecycleBin     bool
	ID               int64
	TenantName       string
	CompatMode       string // mysql | oracle
	PrimaryZone      string
	LockoutThreshold int
	Users            map[string]*SimUser
	Params           map[string]string
	GlobalVars       map[string]string
}

type SimCluster struct {
	OCPClusterID int64
	OBClusterID  int64
	ClusterName  string
	OBVersion    string
	Status       string
	ClusterType  string
	OBProxyHost  string
	OBProxyPort  int
	Zones        []string
	Tenants      map[string]*SimTenant // key: tenantName (lowercase for lookup, or exact)
}

type SimState struct {
	mu               sync.RWMutex
	AK               string
	SK               string
	AdminAK          string
	AdminSK          string
	BasicROU         string
	BasicROP         string
	BasicU           string
	BasicP           string
	Clusters         map[string]*SimCluster // key: clusterName
	NextCID          int64
	NextTID          int64
	NextTaskID       int64
	Tasks            map[int64]string
	FailNextParamSub string
}

func NewDefaultSimState(obproxyHost string, obproxyPort int) *SimState {
	if obproxyHost == "" {
		obproxyHost = "obsim"
	}
	if obproxyPort <= 0 {
		obproxyPort = 2883
	}
	s := &SimState{
		AK:         "lab-ak",
		SK:         "lab-sk-secret",
		AdminAK:    "lab-admin-ak",
		AdminSK:    "lab-admin-sk-secret",
		BasicROU:   "ro_user",
		BasicROP:   "OcpRo#1",
		BasicU:     "admin",
		BasicP:     "OcpAdmin#1",
		Clusters:   make(map[string]*SimCluster),
		NextCID:    101,
		NextTID:    1001,
		NextTaskID: 5001,
		Tasks:      make(map[int64]string),
	}

	s.seedCluster("aptv4", "4.2.5.3", obproxyHost, obproxyPort, func(c *SimCluster) {
		s.addSysTenant(c, "SysRoot#2026", "view", "SysView#2026")
		// 14 MySQL business tenants covering realistic user & credential mixes
		for i := 1; i <= 14; i++ {
			tname := fmt.Sprintf("t_pay_%02d", i)
			switch {
			case i <= 8:
				s.addBizTenant(c, tname, "mysql", 5, "AdmPool#1", map[string]SimUser{
					"ro_app":    {Username: "ro_app", Password: "RoPool#1", Role: "readonly", PrivilegeSummary: "GRANT SELECT ON *.* TO 'ro_app'@'%'"},
					"app_rw":    {Username: "app_rw", Password: "app_rw", Role: "biz", PrivilegeSummary: "GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'app_rw'@'%'"},
					"svc_check": {Username: "svc_check", Password: "IndepPwd#99", Role: "biz", PrivilegeSummary: "GRANT SELECT, INSERT ON app.* TO 'svc_check'@'%'"},
				})
			case i <= 11:
				// Missing readonly user, only biz user with non-same password
				s.addBizTenant(c, tname, "mysql", 5, "AdmPool#2", map[string]SimUser{
					"biz_core": {Username: "biz_core", Password: "ProdBizPwd#88", Role: "biz", PrivilegeSummary: "GRANT ALL ON app.* TO 'biz_core'@'%'"},
				})
			case i <= 13:
				// Readonly user exists, but password is unknown (not in RoPool#1)
				s.addBizTenant(c, tname, "mysql", 5, "AdmPool#1", map[string]SimUser{
					"ro_legacy": {Username: "ro_legacy", Password: "UnknownRo#77", Role: "readonly", PrivilegeSummary: "GRANT SELECT ON *.* TO 'ro_legacy'@'%'"},
					"t_user":    {Username: "t_user", Password: "t_user", Role: "biz", PrivilegeSummary: "GRANT SELECT, INSERT, UPDATE ON app.* TO 't_user'@'%'"},
				})
			default:
				// Tenant 14: low lockout threshold (4) + AdmPool#2 (triggers anti-lockout cap test)
				s.addBizTenant(c, tname, "mysql", 4, "AdmPool#2", map[string]SimUser{
					"ro_strict": {Username: "ro_strict", Password: "RoPool#1", Role: "readonly", PrivilegeSummary: "GRANT SELECT ON *.* TO 'ro_strict'@'%'"},
				})
			}
		}
		// 4 Oracle mode tenants
		for i := 1; i <= 4; i++ {
			tname := fmt.Sprintf("t_ora_%02d", i)
			s.addBizTenant(c, tname, "oracle", 5, "AdmPool#1", map[string]SimUser{
				"RO_ORA":  {Username: "RO_ORA", Password: "RoPool#1", Role: "readonly"},
				"ORA_APP": {Username: "ORA_APP", Password: "ORA_APP", Role: "biz"},
			})
		}
		// 2 tenants with special admin passwords NOT in AdmPool#1/AdmPool#2 -> must stay unmatched_admin
		s.addBizTenant(c, "t_noadm_01", "mysql", 5, "SpecialAdm#9", map[string]SimUser{
			"app_u": {Username: "app_u", Password: "123", Role: "biz", PrivilegeSummary: "GRANT SELECT, INSERT ON *.* TO 'app_u'@'%'"},
		})
		s.addBizTenant(c, "t_noadm_02", "oracle", 5, "SpecialAdm#9", nil)
		s.addBizTenant(c, "t_shared", "mysql", 5, "AdmPool#1", map[string]SimUser{
			"ro_shared": {Username: "ro_shared", Password: "RoPool#1", Role: "readonly", PrivilegeSummary: "GRANT SELECT ON *.* TO 'ro_shared'@'%'"},
		})
	})

	s.seedCluster("apv4", "4.3.5.3", obproxyHost, obproxyPort, func(c *SimCluster) {
		s.addSysTenant(c, "SysRoot#2026", "view", "SysView#2026")
		s.addBizTenant(c, "t_core_01", "mysql", 5, "AdmPool#1", map[string]SimUser{
			"ro_core":  {Username: "ro_core", Password: "RoPool#1", Role: "readonly", PrivilegeSummary: "GRANT SELECT ON *.* TO 'ro_core'@'%'"},
			"biz_core": {Username: "biz_core", Password: "biz_core", Role: "biz", PrivilegeSummary: "GRANT SELECT, INSERT, UPDATE ON *.* TO 'biz_core'@'%'"},
		})
		s.addBizTenant(c, "t_core_ora", "oracle", 5, "AdmPool#2", map[string]SimUser{
			"RO_CORE": {Username: "RO_CORE", Password: "RoPool#1", Role: "readonly"},
		})
		s.addBizTenant(c, "t_shared", "mysql", 5, "AdmPool#1", map[string]SimUser{
			"ro_shared": {Username: "ro_shared", Password: "RoPool#1", Role: "readonly", PrivilegeSummary: "GRANT SELECT ON *.* TO 'ro_shared'@'%'"},
		})
	})

	s.seedCluster("cs_dev", "2.2.77", obproxyHost, obproxyPort, func(c *SimCluster) {
		s.addSysTenant(c, "SysRoot#2026", "", "")
		s.addBizTenant(c, "t_dev_v2", "mysql", 5, "AdmPool#1", map[string]SimUser{
			"ro_v2":  {Username: "ro_v2", Password: "RoPool#1", Role: "readonly", PrivilegeSummary: "GRANT SELECT ON *.* TO 'ro_v2'@'%'"},
			"dev_rw": {Username: "dev_rw", Password: "dev_rw", Role: "biz", PrivilegeSummary: "GRANT INSERT, UPDATE ON *.* TO 'dev_rw'@'%'"},
		})
	})

	s.seedCluster("cs_dev_v3", "3.2.4.8", obproxyHost, obproxyPort, func(c *SimCluster) {
		s.addSysTenant(c, "SysRoot#2026", "", "")
		s.addBizTenant(c, "t_dev_v3", "mysql", 5, "AdmPool#1", map[string]SimUser{
			"ro_v3": {Username: "ro_v3", Password: "RoPool#1", Role: "readonly", PrivilegeSummary: "GRANT SELECT ON *.* TO 'ro_v3'@'%'"},
		})
	})

	// OCP meta database cluster (used to test Layer 1 cluster ignore feature)
	s.seedCluster("ocp_meta", "4.2.5.3", obproxyHost, obproxyPort, func(c *SimCluster) {
		s.addSysTenant(c, "SysRoot#2026", "", "")
		s.addBizTenant(c, "ocp_meta_db", "mysql", 5, "MetaOnly#1", nil)
	})

	return s
}

func (s *SimState) seedCluster(name, obVer, host string, port int, fn func(*SimCluster)) {
	cid := s.NextCID
	s.NextCID++
	c := &SimCluster{
		OCPClusterID: cid,
		OBClusterID:  cid - 100,
		ClusterName:  name,
		OBVersion:    obVer,
		Status:       "RUNNING",
		ClusterType:  "PRIMARY",
		OBProxyHost:  host,
		OBProxyPort:  port,
		Zones:        []string{"zone1", "zone2", "zone3"},
		Tenants:      make(map[string]*SimTenant),
	}
	fn(c)
	s.Clusters[name] = c
}

func (s *SimState) addSysTenant(c *SimCluster, rootPwd, roUser, roPwd string) {
	tid := s.NextTID
	s.NextTID++
	users := map[string]*SimUser{
		"root": {Username: "root", Password: rootPwd, Role: "admin", PrivilegeSummary: "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%'"},
	}
	if roUser != "" {
		users[roUser] = &SimUser{Username: roUser, Password: roPwd, Role: "readonly", PrivilegeSummary: "GRANT SELECT ON oceanbase.* TO '" + roUser + "'@'%'"}
	}
	c.Tenants["sys"] = &SimTenant{
		ID: 100000 + tid, OBTenantID: 1, Status: "NORMAL", TenantName: "sys", CompatMode: "mysql", LockoutThreshold: 5, Users: users,
	}
}

func (s *SimState) addBizTenant(c *SimCluster, name, mode string, threshold int, adminPwd string, extra map[string]SimUser) {
	tid := s.NextTID
	s.NextTID++
	adminName := "root"
	if strings.EqualFold(mode, "oracle") {
		adminName = "SYS"
	}
	users := map[string]*SimUser{
		adminName: {Username: adminName, Password: adminPwd, Role: "admin", PrivilegeSummary: "GRANT ALL PRIVILEGES ON *.* TO '" + adminName + "'@'%'"},
	}
	for k, u := range extra {
		uc := u
		users[k] = &uc
	}
	// Assign unbalanced initial primaryZone (more zone1;zone2 than zone2;zone1) so recommender picks zone2;zone1
	pz := "zone1;zone2"
	if tid%3 == 0 {
		pz = "zone2;zone1"
	}
	c.Tenants[name] = &SimTenant{
		ID:               100000 + tid,
		OBTenantID:       tid,
		Status:           "NORMAL",
		TenantName:       name,
		CompatMode:       strings.ToLower(mode),
		PrimaryZone:      pz,
		LockoutThreshold: threshold,
		Users:            users,
		Params: map[string]string{
			"enable_sql_audit": "true",
			"undo_retention":   "1800",
		},
		GlobalVars: map[string]string{
			"time_zone":        "+08:00",
			"ob_query_timeout": "10000000",
		},
	}
}

func (s *SimState) AddTenantDynamic(clusterName, tenantName, mode, adminPwd, roUser, roPwd, bizUser, bizPwd string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.Clusters[clusterName]
	if !ok {
		return fmt.Errorf("cluster %q not found", clusterName)
	}
	if _, exists := c.Tenants[tenantName]; exists {
		return fmt.Errorf("tenant %s/%s already exists", clusterName, tenantName)
	}
	if mode == "" {
		mode = "mysql"
	}
	if adminPwd == "" {
		adminPwd = "AdmPool#1"
	}
	extra := make(map[string]SimUser)
	if roUser != "" {
		extra[roUser] = SimUser{Username: roUser, Password: roPwd, Role: "readonly", PrivilegeSummary: "GRANT SELECT ON *.* TO '" + roUser + "'@'%'"}
	}
	if bizUser != "" {
		extra[bizUser] = SimUser{Username: bizUser, Password: bizPwd, Role: "biz", PrivilegeSummary: "GRANT SELECT, INSERT, UPDATE ON *.* TO '" + bizUser + "'@'%'"}
	}
	s.addBizTenant(c, tenantName, mode, 5, adminPwd, extra)
	return nil
}

func (s *SimState) AddUserDynamic(clusterName, tenantName, username, password, role, grants string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.Clusters[clusterName]
	if !ok {
		return fmt.Errorf("cluster %q not found", clusterName)
	}
	t, ok := c.Tenants[tenantName]
	if !ok {
		return fmt.Errorf("tenant %s/%s not found", clusterName, tenantName)
	}
	if grants == "" {
		if role == "readonly" {
			grants = fmt.Sprintf("GRANT SELECT ON *.* TO '%s'@'%%'", username)
		} else {
			grants = fmt.Sprintf("GRANT SELECT, INSERT, UPDATE ON *.* TO '%s'@'%%'", username)
		}
	}
	t.Users[username] = &SimUser{
		Username: username, Password: password, Role: role, PrivilegeSummary: grants,
	}
	return nil
}

func (s *SimState) ResetLocks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.Clusters {
		for _, t := range c.Tenants {
			for _, u := range t.Users {
				u.FailCount = 0
				u.Locked = false
			}
		}
	}
}
