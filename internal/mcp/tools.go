package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"mcp-teleport-analyzer/internal/checks"
	"mcp-teleport-analyzer/internal/models"
	"mcp-teleport-analyzer/internal/normalize"
	"mcp-teleport-analyzer/internal/teleport"
)

// RegisterAllTools registers all tools, resources, and prompts on the server.
func RegisterAllTools(srv *Server, a *teleport.Adapter) {
	registerConnectivityTools(srv, a)
	registerInventoryTools(srv, a)
	registerRBACTools(srv, a)
	registerPKITools(srv, a)
	registerTokenTools(srv, a)
	registerAuditTools(srv, a)
	registerConfigTools(srv, a)
	registerMetaTools(srv)
	registerResources(srv, a)
	RegisterExtendedTools(srv, a)
	RegisterDiagnosticTools(srv, a)
	RegisterClientTools(srv, a)
}

// ---- Helper builders ----

func schema(props map[string]any, required []string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func findingMessages(findings []models.Finding) []string {
	msgs := make([]string, 0, len(findings))
	for _, f := range findings {
		msgs = append(msgs, "["+string(f.Severity)+"] "+f.Title)
	}
	return msgs
}

func toolResult(data any) []ContentBlock {
	r := models.ToolResult{OK: true, Data: data}
	b, _ := json.Marshal(r)
	return []ContentBlock{{Type: "text", Text: string(b)}}
}

func toolError(err error) []ContentBlock {
	r := models.ToolResult{OK: false, Error: err.Error()}
	b, _ := json.Marshal(r)
	return []ContentBlock{{Type: "text", Text: string(b)}}
}

func toolWarn(data any, warnings []string) []ContentBlock {
	r := models.ToolResult{OK: true, Data: data, Warnings: warnings}
	b, _ := json.Marshal(r)
	return []ContentBlock{{Type: "text", Text: string(b)}}
}

func strArg(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return v
}

func intArg(args map[string]any, key string, def int) int {
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	default:
		return def
	}
}

// ---- Connectivity ----

func registerConnectivityTools(srv *Server, a *teleport.Adapter) {
	srv.RegisterTool(ToolDef{
		Name:        "teleport.ping",
		Description: "Ping the Teleport Auth server and return cluster info.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.TCtlStatus(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.status",
		Description: "Get the tsh/auth status including certificate expiry.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.TSHStatus(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.whoami",
		Description: "Get the current authenticated identity.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.TSHWhoAmI(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.readyz",
		Description: "Check the Teleport proxy /readyz health endpoint.",
		InputSchema: schema(map[string]any{
			"proxy_addr": strProp("Proxy address (host:port). Defaults to configured proxy."),
		}, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.FetchReadyz(ctx, strArg(args, "proxy_addr"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})
}

// ---- Inventory ----

func registerInventoryTools(srv *Server, a *teleport.Adapter) {
	srv.RegisterTool(ToolDef{
		Name:        "teleport.inventory.nodes",
		Description: "List all registered nodes with stale heartbeat analysis.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetNodes(ctx)
		if err != nil {
			return toolError(err), nil
		}
		inv, err := normalize.Nodes(data)
		if err != nil {
			return toolError(err), nil
		}
		var warnings []string
		warnings = append(warnings, findingMessages(checks.StaleNodeFindings(inv))...)
		warnings = append(warnings, findingMessages(checks.VersionSkewFindings(inv.VersionSkew))...)
		return toolWarn(inv, warnings), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.inventory.proxies",
		Description: "List all proxy servers.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetProxies(ctx)
		if err != nil {
			return toolError(err), nil
		}
		inv, err := normalize.Proxies(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(inv), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.inventory.databases",
		Description: "List all database servers and databases.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		srvData, err := a.GetDBServers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		dbData, err := a.GetDatabases(ctx)
		if err != nil {
			return toolError(err), nil
		}
		inv, err := normalize.Databases(srvData, dbData)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(inv), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.inventory.kubernetes",
		Description: "List all Kubernetes servers and clusters.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		srvData, err := a.GetKubeServers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		clData, err := a.GetKubeClusters(ctx)
		if err != nil {
			return toolError(err), nil
		}
		inv, err := normalize.Kubernetes(srvData, clData)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(inv), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.inventory.apps",
		Description: "List all application servers and apps.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		srvData, err := a.GetAppServers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		appData, err := a.GetApps(ctx)
		if err != nil {
			return toolError(err), nil
		}
		inv, err := normalize.Apps(srvData, appData)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(inv), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.inventory.windows_desktops",
		Description: "List all Windows Desktop Services and desktops.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		svcData, err := a.GetWindowsDesktopServices(ctx)
		if err != nil {
			return toolError(err), nil
		}
		deskData, err := a.GetWindowsDesktops(ctx)
		if err != nil {
			return toolError(err), nil
		}
		inv, err := normalize.WindowsDesktops(svcData, deskData)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(inv), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.inventory.users_roles",
		Description: "List all users and roles.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		userData, err := a.GetUsers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		roleData, err := a.GetRoles(ctx)
		if err != nil {
			return toolError(err), nil
		}
		users, _ := normalize.Users(userData)
		roles, _ := normalize.Roles(roleData)
		inv := models.UsersRolesInventory{
			Users:      users,
			Roles:      roles,
			TotalUsers: len(users),
			TotalRoles: len(roles),
		}
		return toolResult(inv), nil
	})
}

// ---- RBAC ----

func registerRBACTools(srv *Server, a *teleport.Adapter) {
	srv.RegisterTool(ToolDef{
		Name:        "teleport.rbac.role",
		Description: "Get detailed information about a single role.",
		InputSchema: schema(map[string]any{"name": strProp("Role name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		name := strArg(args, "name")
		roleData, err := a.GetRoles(ctx)
		if err != nil {
			return toolError(err), nil
		}
		roles, err := normalize.Roles(roleData)
		if err != nil {
			return toolError(err), nil
		}
		for _, r := range roles {
			if r.Name == name {
				return toolResult(r), nil
			}
		}
		return toolError(fmt.Errorf("role %q not found", name)), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.rbac.whoami",
		Description: "Get the current user's roles and effective permissions.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetCurrentUserRoles(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.rbac.risk_scan",
		Description: "Scan all roles and users for RBAC misconfigurations.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		roleData, err := a.GetRoles(ctx)
		if err != nil {
			return toolError(err), nil
		}
		userData, err := a.GetUsers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		roles, _ := normalize.Roles(roleData)
		users, _ := normalize.Users(userData)
		report := checks.RBACRiskScan(roles, users)
		return toolResult(report), nil
	})
}

// ---- PKI ----

func registerPKITools(srv *Server, a *teleport.Adapter) {
	srv.RegisterTool(ToolDef{
		Name:        "teleport.pki.ca_summary",
		Description: "List all certificate authorities and their rotation state.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetCertAuthorities(ctx)
		if err != nil {
			return toolError(err), nil
		}
		cas, err := normalize.CertAuthorities(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(cas), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.pki.cert_health",
		Description: "Check CA expiry and rotation health.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetCertAuthorities(ctx)
		if err != nil {
			return toolError(err), nil
		}
		cas, err := normalize.CertAuthorities(data)
		if err != nil {
			return toolError(err), nil
		}
		findings := checks.CertHealthFindings(cas)
		return toolWarn(cas, findingMessages(findings)), nil
	})
}

// ---- Tokens ----

func registerTokenTools(srv *Server, a *teleport.Adapter) {
	srv.RegisterTool(ToolDef{
		Name:        "teleport.tokens.summary",
		Description: "List all join tokens with expiry and risk analysis.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetTokens(ctx)
		if err != nil {
			return toolError(err), nil
		}
		summary, err := normalize.Tokens(data)
		if err != nil {
			return toolError(err), nil
		}
		findings := checks.TokenRiskFindings(*summary)
		return toolWarn(summary, findingMessages(findings)), nil
	})
}

// ---- Audit ----

func registerAuditTools(srv *Server, a *teleport.Adapter) {
	srv.RegisterTool(ToolDef{
		Name:        "teleport.audit.events",
		Description: "Query the audit log for recent events.",
		InputSchema: schema(map[string]any{
			"start":       strProp("Start time (RFC3339). Defaults to 24h ago."),
			"end":         strProp("End time (RFC3339). Defaults to now."),
			"event_types": strProp("Comma-separated event types to filter."),
			"limit":       intProp("Maximum number of events (default 500)."),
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
		eventTypes := splitCSV(strArg(args, "event_types"))
		limit := intArg(args, "limit", 500)

		data, err := a.GetAuditEvents(ctx, start, end, eventTypes, limit)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.audit.summary",
		Description: "Aggregate audit event statistics.",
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

		data, err := a.GetAuditEvents(ctx, start, end, nil, 1000)
		if err != nil {
			return toolError(err), nil
		}
		summary, err := normalize.AuditEvents(data)
		if err != nil {
			return toolError(err), nil
		}
		anomalies := checks.AuditAnomalyFindings(summary.Events)
		return toolWarn(summary, findingMessages(anomalies)), nil
	})
}

// ---- Config ----

func registerConfigTools(srv *Server, a *teleport.Adapter) {
	registerConfigToolsImpl(srv, a)
}

// ---- Meta ----

func registerMetaTools(srv *Server) {
	registerMetaToolsImpl(srv)
}

// ---- Resources ----

func registerResources(srv *Server, a *teleport.Adapter) {
	registerResourcesImpl(srv, a)
}

