package onboard

import (
	"fmt"
	"strings"

	"obtool/internal/ob"
	"obtool/internal/protocol"
	"obtool/internal/store"
)

// PlanTenantReconcile compares one complete remote inventory with its local registry.
func PlanTenantReconcile(local []store.TenantIdentity, remote []ob.DiscoveredTenant, allowEmpty bool) ([]protocol.TenantReconcileItem, []store.TenantChange, []string, error) {
	byOB, byOCP := make(map[int64]int), make(map[int64]int)
	byName := make(map[string]int)
	for i, r := range remote {
		if strings.TrimSpace(r.TenantName) == "" || strings.EqualFold(r.TenantName, "sys") || r.OBTenantID < 0 || r.OCPTenantID < 0 {
			return nil, nil, nil, fmt.Errorf("远端返回了无效的业务租户")
		}
		if r.OBTenantID > 0 {
			if _, ok := byOB[r.OBTenantID]; ok {
				return nil, nil, nil, fmt.Errorf("远端返回了重复的 OceanBase 租户编号 %d", r.OBTenantID)
			}
			byOB[r.OBTenantID] = i
		}
		if r.OCPTenantID > 0 {
			if _, ok := byOCP[r.OCPTenantID]; ok {
				return nil, nil, nil, fmt.Errorf("远端返回了重复的 OCP 租户编号 %d", r.OCPTenantID)
			}
			byOCP[r.OCPTenantID] = i
		}
		previous, exists := byName[r.TenantName]
		if !exists || remote[previous].MissingReason() != "" {
			byName[r.TenantName] = i
		} else if r.MissingReason() == "" {
			return nil, nil, nil, fmt.Errorf("远端存在重名的存活租户 %s", r.TenantName)
		}
	}

	occupied := make(map[string]int64)
	for _, t := range local {
		if strings.EqualFold(t.TenantName, "sys") {
			continue
		}
		if !allowEmpty && len(remote) == 0 && t.Status == "active" {
			return nil, nil, []string{"远端返回零条用户租户，已暂停此集群的失效标记。"}, nil
		}
		if t.Status != "missing" {
			occupied[t.TenantName] = t.ID
		}
	}

	matched := make(map[int64]int)
	claimed := make(map[int]int64)
	for _, t := range local {
		if strings.EqualFold(t.TenantName, "sys") {
			continue
		}
		i, found := byOB[t.OBTenantID]
		if !found {
			i, found = byOCP[t.OCPTenantID]
			// A conflicting OceanBase ID wins over an OCP ID match.
			found = found && (t.OBTenantID == 0 || remote[i].OBTenantID == 0)
		}
		if found {
			if claimed[i] != 0 {
				return nil, nil, nil, fmt.Errorf("多个本地台账记录匹配同一远端租户 %s", remote[i].TenantName)
			}
			matched[t.ID], claimed[i] = i, t.ID
		}
	}

	var items []protocol.TenantReconcileItem
	var warnings []string
	changes := make(map[int64]store.TenantChange)
	for _, t := range local {
		if strings.EqualFold(t.TenantName, "sys") {
			continue
		}
		i, found := matched[t.ID]
		sameName, nameExists := byName[t.TenantName]
		if !found && nameExists && t.Status != "missing" && t.OBTenantID == 0 && t.OCPTenantID == 0 && claimed[sameName] == 0 {
			i, found = sameName, true
			claimed[i] = t.ID
		}
		item := protocol.TenantReconcileItem{TenantID: t.ID, TenantName: t.TenantName, OBTenantID: t.OBTenantID, OCPTenantID: t.OCPTenantID}
		ch := store.TenantChange{Before: t, Name: t.TenantName, Status: t.Status, OBTenantID: t.OBTenantID, OCPTenantID: t.OCPTenantID}
		if found {
			r := remote[i]
			item.RemoteStatus = r.ReportStatus()
			if r.OBTenantID > 0 {
				ch.OBTenantID = r.OBTenantID
			}
			if r.OCPTenantID > 0 {
				ch.OCPTenantID = r.OCPTenantID
			}
			if reason := r.MissingReason(); reason != "" {
				if t.Status == "missing" {
					continue
				}
				item.Action, ch.Status, ch.MissingReason = "missing", "missing", reason
				if nameExists && sameName != i && remote[sameName].MissingReason() == "" {
					ch.MissingReason = "recreated"
				}
			} else {
				ch.Name = r.TenantName
				switch {
				case t.Status == "missing":
					if owner := occupied[ch.Name]; owner != 0 {
						warnings = append(warnings, fmt.Sprintf("租户 %s 恢复时目标名 %s 已被台账占用，已跳过。", t.TenantName, ch.Name))
						continue
					}
					item.Action, ch.Status = "restore", "active"
				case ch.Name != t.TenantName:
					item.Action = "rename"
				case ch.OBTenantID != t.OBTenantID || ch.OCPTenantID != t.OCPTenantID:
					item.Action = "backfill"
				case item.RemoteStatus != "" && item.RemoteStatus != "NORMAL":
					item.Action = "remote_status"
				default:
					continue
				}
			}
		} else {
			if t.Status == "missing" {
				continue
			}
			item.Action, ch.Status, ch.MissingReason = "missing", "missing", "not_found"
			if nameExists {
				r := remote[sameName]
				item.RemoteStatus = r.ReportStatus()
				switch {
				case t.OBTenantID > 0 && r.OBTenantID > 0,
					t.OCPTenantID > 0 && r.OCPTenantID > 0,
					claimed[sameName] != 0:
					ch.MissingReason = "recreated"
				default:
					warnings = append(warnings, fmt.Sprintf("租户 %s 缺少可比较的远端编号，已跳过。", t.TenantName))
					continue
				}
			}
		}
		if ch.Name != t.TenantName {
			item.NewName = ch.Name
		}
		item.OBTenantID, item.OCPTenantID, item.MissingReason = ch.OBTenantID, ch.OCPTenantID, ch.MissingReason
		if item.Action == "rename" {
			item.DependsOn = occupied[ch.Name]
		}
		if item.Action != "remote_status" {
			changes[t.ID] = ch
		}
		items = append(items, item)
	}

	// A rename can proceed when its target is vacant or is released by another change.
	// Repeating the check propagates an occupied target through the entire chain.
	for {
		removed := false
		for _, item := range items {
			if _, ok := changes[item.TenantID]; !ok || item.DependsOn == 0 {
				continue
			}
			other, ok := changes[item.DependsOn]
			if ok && (other.Status == "missing" || other.Name != other.Before.TenantName) {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("租户 %s 改名时目标名 %s 已被台账占用，已跳过。", item.TenantName, item.NewName))
			delete(changes, item.TenantID)
			removed = true
		}
		if !removed {
			break
		}
	}

	var report []protocol.TenantReconcileItem
	var apply []store.TenantChange
	for _, item := range items {
		if ch, ok := changes[item.TenantID]; ok {
			report = append(report, item)
			apply = append(apply, ch)
		} else if item.Action == "remote_status" {
			report = append(report, item)
		}
	}
	for i, r := range remote {
		if claimed[i] != 0 {
			continue
		}
		action := "unmanaged"
		if r.MissingReason() != "" {
			action = "remote_status"
		}
		report = append(report, protocol.TenantReconcileItem{
			TenantName: r.TenantName, Action: action, OBTenantID: r.OBTenantID, OCPTenantID: r.OCPTenantID,
			RemoteStatus: r.ReportStatus(), MissingReason: r.MissingReason(),
		})
	}
	return report, apply, warnings, nil
}
