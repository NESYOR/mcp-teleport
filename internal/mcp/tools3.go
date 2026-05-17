package mcp

import (
	"context"
	"encoding/json"
	"time"

	"mcp-teleport-analyzer/internal/normalize"
	"mcp-teleport-analyzer/internal/teleport"
)

// RegisterExtendedTools registers access requests, locks, extended inventory,
// alerts, recordings, access lists, bot instances, sessions, clusters, MFA,
// auth servers, and tsh-perspective tools.
func RegisterExtendedTools(srv *Server, a *teleport.Adapter) {
	// Access Requests
	srv.RegisterTool(ToolDef{
		Name:        "teleport.requests.list",
		Description: "List all access requests.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetAccessRequests(ctx)
		if err != nil {
			return toolError(err), nil
		}
		result, err := normalize.AccessRequests(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.requests.get",
		Description: "Get a specific access request by ID.",
		InputSchema: schema(map[string]any{"req_id": strProp("Access request ID")}, []string{"req_id"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		id := strArg(args, "req_id")
		data, err := a.GetAccessRequest(ctx, id)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.requests.approve",
		Description: "Approve an access request.",
		InputSchema: schema(map[string]any{
			"req_id": strProp("Access request ID"),
			"reason": strProp("Approval reason"),
			"roles":  strProp("Comma-separated roles to grant (optional)"),
		}, []string{"req_id"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		id := strArg(args, "req_id")
		reason := strArg(args, "reason")
		roles := splitCSV(strArg(args, "roles"))
		data, err := a.ApproveAccessRequest(ctx, id, reason, roles)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.requests.deny",
		Description: "Deny an access request.",
		InputSchema: schema(map[string]any{
			"req_id": strProp("Access request ID"),
			"reason": strProp("Denial reason"),
		}, []string{"req_id"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		id := strArg(args, "req_id")
		reason := strArg(args, "reason")
		data, err := a.DenyAccessRequest(ctx, id, reason)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Locks
	srv.RegisterTool(ToolDef{
		Name:        "teleport.locks.list",
		Description: "List all active locks.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetLocks(ctx)
		if err != nil {
			return toolError(err), nil
		}
		result, err := normalize.Locks(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(result), nil
	})

	// Extended Inventory
	srv.RegisterTool(ToolDef{
		Name:        "teleport.inventory.status",
		Description: "Get cluster server version and name.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetInventoryStatus(ctx)
		if err != nil {
			return toolError(err), nil
		}
		result, err := normalize.InventoryStatus(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.inventory.instances",
		Description: "List all unified inventory instances.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetInventoryList(ctx)
		if err != nil {
			return toolError(err), nil
		}
		result, err := normalize.InventoryList(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(result), nil
	})

	// Alerts
	srv.RegisterTool(ToolDef{
		Name:        "teleport.alerts.list",
		Description: "List all active cluster alerts.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetAlerts(ctx)
		if err != nil {
			return toolError(err), nil
		}
		result, err := normalize.Alerts(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(result), nil
	})

	// Recordings
	srv.RegisterTool(ToolDef{
		Name:        "teleport.recordings.list",
		Description: "List session recordings within a time range.",
		InputSchema: schema(map[string]any{
			"start": strProp("Start time (RFC3339). Defaults to 24h ago."),
			"end":   strProp("End time (RFC3339). Defaults to now."),
		}, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		end := time.Now()
		start := end.Add(-24 * time.Hour)
		if s := strArg(args, "start"); s != "" {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				start = t
			}
		}
		if e := strArg(args, "end"); e != "" {
			if t, err := time.Parse(time.RFC3339, e); err == nil {
				end = t
			}
		}
		data, err := a.GetRecordingsList(ctx, start, end)
		if err != nil {
			return toolError(err), nil
		}
		result, err := normalize.Recordings(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(result), nil
	})

	// Access Lists
	srv.RegisterTool(ToolDef{
		Name:        "teleport.access_lists.list",
		Description: "List all access lists.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetAccessLists(ctx)
		if err != nil {
			return toolError(err), nil
		}
		result, err := normalize.AccessLists(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.access_lists.get",
		Description: "Get a specific access list by name.",
		InputSchema: schema(map[string]any{"name": strProp("Access list name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetAccessList(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Bot Instances
	srv.RegisterTool(ToolDef{
		Name:        "teleport.bots.instances",
		Description: "List bot instances, optionally filtered by bot name.",
		InputSchema: schema(map[string]any{
			"bot_name": strProp("Bot name to filter by (optional)"),
		}, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetBotInstances(ctx, strArg(args, "bot_name"))
		if err != nil {
			return toolError(err), nil
		}
		result, err := normalize.BotInstances(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(result), nil
	})

	// Sessions
	srv.RegisterTool(ToolDef{
		Name:        "teleport.sessions.list",
		Description: "List active sessions.",
		InputSchema: schema(map[string]any{
			"kind": strProp("Session kind to filter (ssh, k8s, db, app, windows)"),
		}, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.TSHSessionsList(ctx, strArg(args, "kind"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Clusters
	srv.RegisterTool(ToolDef{
		Name:        "teleport.clusters.list",
		Description: "List the local cluster and all trusted remote clusters.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.TSHClusters(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// MFA
	srv.RegisterTool(ToolDef{
		Name:        "teleport.mfa.devices",
		Description: "List MFA devices registered for the current user.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetMFADevices(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Auth Servers
	srv.RegisterTool(ToolDef{
		Name:        "teleport.auth_servers.list",
		Description: "List all auth servers.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetAuthServers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// tsh-perspective listings
	srv.RegisterTool(ToolDef{
		Name:        "teleport.nodes.list",
		Description: "List nodes (tsh perspective), optionally filtered by labels.",
		InputSchema: schema(map[string]any{
			"labels": strProp("Label selector (key=value,key2=value2)"),
		}, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.TSHListNodes(ctx, strArg(args, "labels"))
		if err != nil {
			return toolError(err), nil
		}
		inv, err := normalize.Nodes(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(inv), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.kube.list",
		Description: "List Kubernetes clusters.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetKubeClusters(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.apps.list",
		Description: "List applications.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetApps(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.dbs.list",
		Description: "List databases.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetDatabases(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})
}
