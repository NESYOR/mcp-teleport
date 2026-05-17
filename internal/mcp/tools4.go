package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"mcp-teleport-analyzer/internal/checks"
	"mcp-teleport-analyzer/internal/models"
	"mcp-teleport-analyzer/internal/normalize"
	"mcp-teleport-analyzer/internal/teleport"
)

// RegisterDiagnosticTools registers diagnose.access, user.get, audit.user_activity,
// and locks.check_target.
func RegisterDiagnosticTools(srv *Server, a *teleport.Adapter) {
	srv.RegisterTool(ToolDef{
		Name:        "teleport.diagnose.access",
		Description: "Run a step-by-step access diagnosis for a user and resource.",
		InputSchema: schema(map[string]any{
			"username":      strProp("Username to diagnose"),
			"resource_name": strProp("Resource name (node hostname, db name, etc.)"),
			"resource_type": strProp("Resource type: node, database, kube_cluster, app"),
		}, []string{"username", "resource_name", "resource_type"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		username := strArg(args, "username")
		resourceName := strArg(args, "resource_name")
		resourceType := strArg(args, "resource_type")

		usersData, err := a.GetUsers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		rolesData, err := a.GetRoles(ctx)
		if err != nil {
			return toolError(err), nil
		}
		locksData, err := a.GetLocks(ctx)
		if err != nil {
			return toolError(err), nil
		}
		reqsData, err := a.GetAccessRequests(ctx)
		if err != nil {
			return toolError(err), nil
		}

		users, _ := normalize.Users(usersData)
		roles, _ := normalize.Roles(rolesData)
		locksResult, _ := normalize.Locks(locksData)
		reqsResult, _ := normalize.AccessRequests(reqsData)

		var locks []models.Lock
		var requests []models.AccessRequest
		if locksResult != nil {
			locks = locksResult.Locks
		}
		if reqsResult != nil {
			requests = reqsResult.Requests
		}

		resourceLabels, resourceFound, resourceHealthy := resolveResource(ctx, a, resourceName, resourceType)

		diag := checks.DiagnoseUserResourceAccess(
			username, resourceName, resourceType,
			users, roles,
			resourceLabels, resourceFound, resourceHealthy,
			locks, requests,
		)
		return toolResult(diag), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.user.get",
		Description: "Get details about a specific user.",
		InputSchema: schema(map[string]any{"username": strProp("Username")}, []string{"username"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		username := strArg(args, "username")
		usersData, err := a.GetUsers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		users, err := normalize.Users(usersData)
		if err != nil {
			return toolError(err), nil
		}
		for _, u := range users {
			if u.Name == username {
				return toolResult(u), nil
			}
		}
		return toolError(fmt.Errorf("user %q not found", username)), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.audit.user_activity",
		Description: "Get recent audit events for a specific user.",
		InputSchema: schema(map[string]any{
			"username": strProp("Username to query"),
			"hours":    intProp("Hours to look back (default 24)"),
		}, []string{"username"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		username := strArg(args, "username")
		hours := intArg(args, "hours", 24)
		end := time.Now()
		start := end.Add(-time.Duration(hours) * time.Hour)

		data, err := a.GetAuditEvents(ctx, start, end, nil, 500)
		if err != nil {
			return toolError(err), nil
		}
		summary, err := normalize.AuditEvents(data)
		if err != nil {
			return toolError(err), nil
		}

		var filtered []models.AuditEvent
		for _, ev := range summary.Events {
			if ev.User == username {
				filtered = append(filtered, ev)
			}
		}
		result := map[string]any{
			"username": username,
			"hours":    hours,
			"count":    len(filtered),
			"events":   filtered,
		}
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.locks.check_target",
		Description: "Check if any locks apply to a specific user.",
		InputSchema: schema(map[string]any{"username": strProp("Username to check")}, []string{"username"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		username := strArg(args, "username")

		usersData, err := a.GetUsers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		locksData, err := a.GetLocks(ctx)
		if err != nil {
			return toolError(err), nil
		}

		users, _ := normalize.Users(usersData)
		locksResult, _ := normalize.Locks(locksData)

		var userRoles []string
		for _, u := range users {
			if u.Name == username {
				userRoles = u.Roles
				break
			}
		}

		var activeLocks []models.Lock
		if locksResult != nil {
			for _, lock := range locksResult.Locks {
				if isLockTargetUser(lock.Target, username, userRoles) {
					activeLocks = append(activeLocks, lock)
				}
			}
		}

		result := map[string]any{
			"username":     username,
			"locked":       len(activeLocks) > 0,
			"active_locks": activeLocks,
		}
		return toolResult(result), nil
	})
}

func isLockTargetUser(target, username string, roles []string) bool {
	if target == "user:"+username {
		return true
	}
	for _, role := range roles {
		if target == "role:"+role {
			return true
		}
	}
	return false
}

// resolveResource looks up resource labels, found, and healthy status.
func resolveResource(ctx context.Context, a *teleport.Adapter, name, resourceType string) (labels map[string]string, found bool, healthy bool) {
	switch resourceType {
	case "node":
		data, err := a.GetNodes(ctx)
		if err != nil {
			return nil, false, false
		}
		inv, err := normalize.Nodes(data)
		if err != nil {
			return nil, false, false
		}
		for _, n := range inv.Nodes {
			if n.Name == name || n.Hostname == name {
				return n.Labels, true, !n.HeartbeatStale
			}
		}

	case "database":
		data, err := a.GetDatabaseByName(ctx, name)
		if err != nil {
			return nil, false, false
		}
		var db struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		}
		_ = json.Unmarshal(data, &db)
		return db.Metadata.Labels, true, true

	case "kube_cluster":
		data, err := a.GetKubeClusterByName(ctx, name)
		if err != nil {
			return nil, false, false
		}
		var cl struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		}
		_ = json.Unmarshal(data, &cl)
		return cl.Metadata.Labels, true, true

	case "app":
		data, err := a.GetAppByName(ctx, name)
		if err != nil {
			return nil, false, false
		}
		var app struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		}
		_ = json.Unmarshal(data, &app)
		return app.Metadata.Labels, true, true
	}
	return nil, false, false
}
