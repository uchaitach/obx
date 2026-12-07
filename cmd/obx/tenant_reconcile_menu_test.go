package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"obtool/internal/protocol"
)

func TestTenantReconcileOverviewPrioritizesIssuesAndCountsOnlyApplicableChanges(t *testing.T) {
	reports := []protocol.TenantReconcileCluster{
		{ClusterName: "consistent"},
		{ClusterName: "changes", Items: []protocol.TenantReconcileItem{
			{Action: "rename", TenantID: 1, DependsOn: 2},
			{Action: "missing", TenantID: 2},
			{Action: "unmanaged"},
			{Action: "remote_status", TenantID: 3},
		}},
		{ClusterName: "blocked", EmptyRemoteBlocked: true},
		{ClusterName: "unavailable", Error: "无法连接"},
	}
	menu := tenantReconcileMenu{preview: summarizeTenantReconcile(reports)}
	if p := menu.preview; p.applicable != 2 || p.unmanaged != 1 || p.remoteStatus != 1 || p.failed != 1 {
		t.Fatalf("unexpected counts: %+v", p)
	}
	_, _, options := menu.summaryOptions()
	var clusters, actions []string
	for _, o := range options {
		if o.IsAction {
			actions = append(actions, o.ID)
		} else {
			clusters = append(clusters, o.Columns[0])
		}
	}
	if want := []string{"unavailable", "blocked", "changes", "consistent"}; !reflect.DeepEqual(clusters, want) {
		t.Fatalf("cluster order = %v, want %v", clusters, want)
	}
	if want := []string{"apply", "allow_empty", "refresh"}; !reflect.DeepEqual(actions, want) {
		t.Fatalf("overview actions = %v, want %v", actions, want)
	}
	if failed := options[3]; failed.Columns[1] != "查询失败" || failed.Columns[2] != "-" {
		t.Fatalf("failed cluster makes a claim about its changes: %+v", failed)
	}
	if !strings.Contains(menu.subtitle(), "已盘点 3/4 个集群 · 查询失败 1 个") {
		t.Fatal(menu.subtitle())
	}

	menu.req.ClusterName = "changes"
	menu.preview = summarizeTenantReconcile(reports[1:2])
	_, _, options = menu.summaryOptions()
	var categories []string
	for _, o := range options {
		if !o.IsAction {
			categories = append(categories, o.ID)
		}
	}
	if want := []string{"missing", "rename", "unmanaged", "remote_status"}; !reflect.DeepEqual(categories, want) {
		t.Fatalf("single cluster categories = %v, want %v", categories, want)
	}
}

func TestTenantReconcileApplyFeedbackUsesRefreshedCounts(t *testing.T) {
	menu := tenantReconcileMenu{
		applied: &protocol.TenantReconcileResp{Applied: 2, Clusters: []protocol.TenantReconcileCluster{
			{ClusterName: "previous-failure", Error: "应用盘点失败"},
			{ClusterName: "changed", Items: []protocol.TenantReconcileItem{
				{Action: "backfill", TenantID: 1},
				{Action: "restore", TenantID: 2},
			}},
		}},
		preview: summarizeTenantReconcile([]protocol.TenantReconcileCluster{
			{ClusterName: "changed", Items: []protocol.TenantReconcileItem{{Action: "missing", TenantID: 3}}},
			{ClusterName: "refresh-failure", Error: "重新盘点失败"},
		}),
	}
	subtitle := menu.subtitle()
	if !strings.Contains(subtitle, "已应用 2 项变更 · 剩余可应用 1 项（仅已盘点集群）") ||
		!strings.Contains(subtitle, "应用盘点失败 1 个集群") {
		t.Fatalf("partial results are not visible: %q", subtitle)
	}
	menu.preview = tenantReconcilePreview{}
	menu.previewErr = errors.New("socket closed")
	subtitle = menu.subtitle()
	if !strings.Contains(subtitle, "已应用 2 项变更") || !strings.Contains(subtitle, "重新盘点失败 · 可重试") ||
		strings.Contains(subtitle, "剩余可应用") {
		t.Fatalf("failed refresh should preserve confirmed results and hide remaining counts: %q", subtitle)
	}
	_, _, opts := menu.summaryOptions()
	if len(opts) != 2 || opts[0].ID != "errors" || opts[1].ID != "refresh" {
		t.Fatalf("failed refresh allowed stale operations: %+v", opts)
	}
}
