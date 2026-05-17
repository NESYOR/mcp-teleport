package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"mcp-teleport-analyzer/internal/checks"
	"mcp-teleport-analyzer/internal/normalize"
	"mcp-teleport-analyzer/internal/teleport"
)

func registerConfigToolsImpl(srv *Server, a *teleport.Adapter) {
	srv.RegisterTool(ToolDef{
		Name:        "teleport.config.get",
		Description: "Get cluster configuration: auth preference, session recording, and networking config.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		authPrefData, err := a.GetAuthPreference(ctx)
		if err != nil {
			return toolError(err), nil
		}
		sessionRecData, err := a.GetSessionRecording(ctx)
		if err != nil {
			return toolError(err), nil
		}
		networkingData, err := a.GetNetworkingConfig(ctx)
		if err != nil {
			return toolError(err), nil
		}
		authPref, _ := normalize.GenericConfig(authPrefData)
		sessionRec, _ := normalize.GenericConfig(sessionRecData)
		networking, _ := normalize.GenericConfig(networkingData)
		result := map[string]any{
			"auth_preference":    authPref,
			"session_recording":  sessionRec,
			"networking_config":  networking,
		}
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.config.validate",
		Description: "Run a full cluster health check and return a ClusterHealthReport.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		nodesData, _ := a.GetNodes(ctx)
		proxiesData, _ := a.GetProxies(ctx)
		rolesData, _ := a.GetRoles(ctx)
		usersData, _ := a.GetUsers(ctx)
		casData, _ := a.GetCertAuthorities(ctx)
		tokensData, _ := a.GetTokens(ctx)
		authPrefData, _ := a.GetAuthPreference(ctx)

		nodes, _ := normalize.Nodes(nodesData)
		proxies, _ := normalize.Proxies(proxiesData)
		roles, _ := normalize.Roles(rolesData)
		users, _ := normalize.Users(usersData)
		cas, _ := normalize.CertAuthorities(casData)
		tokens, _ := normalize.Tokens(tokensData)
		authPref, _ := normalize.GenericConfig(authPrefData)

		findings := checks.ConfigValidateFindings(nodes, proxies, roles, users, cas, *tokens, authPref)
		health := checks.OverallHealth(findings)

		var nodeCount, staleCount, proxyCount, userCount, roleCount int
		if nodes != nil {
			nodeCount = nodes.Total
			staleCount = nodes.Stale
		}
		if proxies != nil {
			proxyCount = proxies.Total
		}
		userCount = len(users)
		roleCount = len(roles)

		report := map[string]any{
			"generated_at":   time.Now().UTC().Format(time.RFC3339),
			"overall_health": health,
			"findings":       findings,
			"metrics": map[string]int{
				"total_nodes":   nodeCount,
				"stale_nodes":   staleCount,
				"total_proxies": proxyCount,
				"total_users":   userCount,
				"total_roles":   roleCount,
			},
		}
		return toolResult(report), nil
	})
}

func registerMetaToolsImpl(srv *Server) {
	srv.RegisterTool(ToolDef{
		Name:        "teleport.capabilities",
		Description: "List all registered tools, resources, and prompts.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		srv.mu.RLock()
		defer srv.mu.RUnlock()

		toolNames := make([]string, 0, len(srv.tools))
		for _, t := range srv.tools {
			toolNames = append(toolNames, normToolName(t.def.Name))
		}
		resourceURIs := make([]string, 0, len(srv.resources))
		for _, r := range srv.resources {
			resourceURIs = append(resourceURIs, r.def.URI)
		}
		promptNames := make([]string, 0, len(srv.prompts))
		for _, p := range srv.prompts {
			promptNames = append(promptNames, p.def.Name)
		}
		result := map[string]any{
			"tools":     toolNames,
			"resources": resourceURIs,
			"prompts":   promptNames,
		}
		return toolResult(result), nil
	})
}

func registerResourcesImpl(srv *Server, a *teleport.Adapter) {
	srv.RegisterResource(ResourceDef{
		URI:         "teleport://cluster/summary",
		Name:        "Cluster Summary",
		Description: "High-level health snapshot of the Teleport cluster.",
		MimeType:    "application/json",
	}, func(ctx context.Context, uri string) ([]ResourceContent, error) {
		text, err := clusterSummaryJSON(ctx, a)
		if err != nil {
			return nil, err
		}
		return []ResourceContent{{URI: uri, MimeType: "application/json", Text: text}}, nil
	})

	srv.RegisterResource(ResourceDef{
		URI:         "teleport://cluster/inventory",
		Name:        "Full Inventory",
		Description: "Complete inventory of all Teleport resource types.",
		MimeType:    "application/json",
	}, func(ctx context.Context, uri string) ([]ResourceContent, error) {
		text, err := fullInventoryJSON(ctx, a)
		if err != nil {
			return nil, err
		}
		return []ResourceContent{{URI: uri, MimeType: "application/json", Text: text}}, nil
	})

	srv.RegisterResource(ResourceDef{
		URI:         "teleport://cluster/rbac",
		Name:        "RBAC Snapshot",
		Description: "All roles and users in JSON.",
		MimeType:    "application/json",
	}, func(ctx context.Context, uri string) ([]ResourceContent, error) {
		rolesData, _ := a.GetRoles(ctx)
		usersData, _ := a.GetUsers(ctx)
		roles, _ := normalize.Roles(rolesData)
		users, _ := normalize.Users(usersData)
		result := map[string]any{"roles": roles, "users": users}
		b, _ := json.Marshal(result)
		return []ResourceContent{{URI: uri, MimeType: "application/json", Text: string(b)}}, nil
	})
}

// clusterSummaryJSON gathers ping + nodes + proxies + users for a health snapshot.
func clusterSummaryJSON(ctx context.Context, a *teleport.Adapter) (string, error) {
	ping, _ := a.TCtlStatus(ctx)
	nodesData, _ := a.GetNodes(ctx)
	proxiesData, _ := a.GetProxies(ctx)
	usersData, _ := a.GetUsers(ctx)

	nodes, _ := normalize.Nodes(nodesData)
	proxies, _ := normalize.Proxies(proxiesData)
	users, _ := normalize.Users(usersData)

	var pingResult any
	_ = json.Unmarshal(ping, &pingResult)

	nodeCount, staleCount := 0, 0
	if nodes != nil {
		nodeCount = nodes.Total
		staleCount = nodes.Stale
	}

	result := map[string]any{
		"cluster":      pingResult,
		"total_nodes":  nodeCount,
		"stale_nodes":  staleCount,
		"total_proxies": len(proxies.Proxies),
		"total_users":  len(users),
		"generated_at": fmt.Sprintf("%s", time.Now().UTC().Format(time.RFC3339)),
	}
	b, err := json.Marshal(result)
	return string(b), err
}

// fullInventoryJSON gathers all resource types.
func fullInventoryJSON(ctx context.Context, a *teleport.Adapter) (string, error) {
	nodesData, _ := a.GetNodes(ctx)
	proxiesData, _ := a.GetProxies(ctx)
	dbSrvData, _ := a.GetDBServers(ctx)
	dbData, _ := a.GetDatabases(ctx)
	kubeSrvData, _ := a.GetKubeServers(ctx)
	kubeClData, _ := a.GetKubeClusters(ctx)
	appSrvData, _ := a.GetAppServers(ctx)
	appData, _ := a.GetApps(ctx)
	wdsSvcData, _ := a.GetWindowsDesktopServices(ctx)
	wdsData, _ := a.GetWindowsDesktops(ctx)

	nodes, _ := normalize.Nodes(nodesData)
	proxies, _ := normalize.Proxies(proxiesData)
	dbs, _ := normalize.Databases(dbSrvData, dbData)
	kube, _ := normalize.Kubernetes(kubeSrvData, kubeClData)
	apps, _ := normalize.Apps(appSrvData, appData)
	windows, _ := normalize.WindowsDesktops(wdsSvcData, wdsData)

	result := map[string]any{
		"nodes":            nodes,
		"proxies":          proxies,
		"databases":        dbs,
		"kubernetes":       kube,
		"apps":             apps,
		"windows_desktops": windows,
		"generated_at":     time.Now().UTC().Format(time.RFC3339),
	}
	b, err := json.Marshal(result)
	return string(b), err
}
