package mcp

import (
	"context"
	"encoding/json"
	"fmt"

	"mcp-teleport-analyzer/internal/normalize"
	"mcp-teleport-analyzer/internal/teleport"
)

// RegisterClientTools registers trusted clusters, SSO, auto-update, cluster info,
// access capabilities, single-resource lookups, and CRUD tools.
func RegisterClientTools(srv *Server, a *teleport.Adapter) {
	// Trusted Clusters
	srv.RegisterTool(ToolDef{
		Name:        "teleport.trusted_clusters.list",
		Description: "List all trusted clusters.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetTrustedClusters(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.trusted_clusters.get",
		Description: "Get a specific trusted cluster by name.",
		InputSchema: schema(map[string]any{"name": strProp("Cluster name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetTrustedCluster(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// SSO
	srv.RegisterTool(ToolDef{
		Name:        "teleport.sso.connectors.list",
		Description: "List all SSO connectors (OIDC, SAML, GitHub).",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetSSOConnectors(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.sso.diagnostic",
		Description: "Get SSO diagnostic information for a login attempt.",
		InputSchema: schema(map[string]any{
			"kind":       strProp("Connector kind: oidc, saml, or github"),
			"request_id": strProp("SSO request ID"),
		}, []string{"kind", "request_id"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetSSODiagnosticInfo(ctx, strArg(args, "kind"), strArg(args, "request_id"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Auto-Update
	srv.RegisterTool(ToolDef{
		Name:        "teleport.auto_update.status",
		Description: "Get auto-update configuration and agent plan.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetAutoUpdateStatus(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Cluster Info
	srv.RegisterTool(ToolDef{
		Name:        "teleport.cluster.info",
		Description: "Get cluster name and version info.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetClusterInfo(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.cluster.audit_config",
		Description: "Get cluster audit configuration.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetClusterAuditConfig(ctx)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Access Capabilities
	srv.RegisterTool(ToolDef{
		Name:        "teleport.access.capabilities",
		Description: "Get access capabilities for a user (requestable roles, etc.).",
		InputSchema: schema(map[string]any{
			"username": strProp("Username (optional, defaults to current user)"),
		}, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetAccessCapabilities(ctx, strArg(args, "username"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Single Lookups
	srv.RegisterTool(ToolDef{
		Name:        "teleport.nodes.get",
		Description: "Get a specific node by name.",
		InputSchema: schema(map[string]any{"name": strProp("Node name or hostname")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		name := strArg(args, "name")
		data, err := a.GetNodes(ctx)
		if err != nil {
			return toolError(err), nil
		}
		inv, err := normalize.Nodes(data)
		if err != nil {
			return toolError(err), nil
		}
		for _, n := range inv.Nodes {
			if n.Name == name || n.Hostname == name {
				return toolResult(n), nil
			}
		}
		return toolError(errorf("node %q not found", name)), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.roles.get",
		Description: "Get a specific role by name.",
		InputSchema: schema(map[string]any{"name": strProp("Role name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		name := strArg(args, "name")
		data, err := a.GetRoles(ctx)
		if err != nil {
			return toolError(err), nil
		}
		roles, err := normalize.Roles(data)
		if err != nil {
			return toolError(err), nil
		}
		for _, r := range roles {
			if r.Name == name {
				return toolResult(r), nil
			}
		}
		return toolError(errorf("role %q not found", name)), nil
	})

	// User CRUD
	srv.RegisterTool(ToolDef{
		Name:        "teleport.users.list",
		Description: "List all users.",
		InputSchema: schema(nil, nil),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.GetUsers(ctx)
		if err != nil {
			return toolError(err), nil
		}
		users, err := normalize.Users(data)
		if err != nil {
			return toolError(err), nil
		}
		return toolResult(users), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.users.create",
		Description: "Create a new user.",
		InputSchema: schema(map[string]any{
			"name":        strProp("Username"),
			"roles":       strProp("Comma-separated roles"),
			"traits_json": strProp("Traits as JSON object (optional)"),
		}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		name := strArg(args, "name")
		roles := splitCSV(strArg(args, "roles"))
		traits := map[string][]string{}
		if tj := strArg(args, "traits_json"); tj != "" {
			_ = json.Unmarshal([]byte(tj), &traits)
		}
		data, err := a.CreateUser(ctx, name, roles, traits)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.users.update",
		Description: "Update an existing user's roles or traits.",
		InputSchema: schema(map[string]any{
			"name":        strProp("Username"),
			"roles":       strProp("Comma-separated roles (replaces existing)"),
			"traits_json": strProp("Traits as JSON object (replaces existing)"),
		}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		name := strArg(args, "name")
		var roles []string
		if r := strArg(args, "roles"); r != "" {
			roles = splitCSV(r)
		}
		var traits map[string][]string
		if tj := strArg(args, "traits_json"); tj != "" {
			traits = map[string][]string{}
			_ = json.Unmarshal([]byte(tj), &traits)
		}
		data, err := a.UpdateUser(ctx, name, roles, traits)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.users.delete",
		Description: "Delete a user.",
		InputSchema: schema(map[string]any{"name": strProp("Username")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.DeleteUser(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Role CRUD
	srv.RegisterTool(ToolDef{
		Name:        "teleport.roles.create",
		Description: "Create or update a role from a JSON spec.",
		InputSchema: schema(map[string]any{
			"name":      strProp("Role name"),
			"spec_json": strProp("Role spec as JSON"),
		}, []string{"name", "spec_json"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.CreateRole(ctx, strArg(args, "name"), json.RawMessage(strArg(args, "spec_json")))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.roles.delete",
		Description: "Delete a role.",
		InputSchema: schema(map[string]any{"name": strProp("Role name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.DeleteRole(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Token CRUD
	srv.RegisterTool(ToolDef{
		Name:        "teleport.tokens.create",
		Description: "Create a new join token.",
		InputSchema: schema(map[string]any{
			"roles":       strProp("Comma-separated roles (e.g. Node,Proxy)"),
			"ttl_hours":   intProp("TTL in hours"),
			"join_method": strProp("Join method: token, iam, gcp, github, etc."),
		}, []string{"roles"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		roles := splitCSV(strArg(args, "roles"))
		ttl := intArg(args, "ttl_hours", 1)
		data, err := a.CreateToken(ctx, roles, ttl, strArg(args, "join_method"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.tokens.delete",
		Description: "Delete a join token.",
		InputSchema: schema(map[string]any{"name": strProp("Token name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.DeleteToken(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Lock CRUD
	srv.RegisterTool(ToolDef{
		Name:        "teleport.locks.create",
		Description: "Create a lock targeting a user, role, or node.",
		InputSchema: schema(map[string]any{
			"target_type":  strProp("Target type: user, role, node, mfa_device, login"),
			"target_value": strProp("Target value"),
			"message":      strProp("Lock message"),
			"ttl_hours":    intProp("TTL in hours (0 = permanent)"),
		}, []string{"target_type", "target_value"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.CreateLock(ctx,
			strArg(args, "target_type"),
			strArg(args, "target_value"),
			strArg(args, "message"),
			intArg(args, "ttl_hours", 0),
		)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.locks.delete",
		Description: "Delete a lock.",
		InputSchema: schema(map[string]any{"name": strProp("Lock name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.DeleteLock(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Node delete
	srv.RegisterTool(ToolDef{
		Name:        "teleport.nodes.delete",
		Description: "Delete a node from the cluster.",
		InputSchema: schema(map[string]any{"name": strProp("Node name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.DeleteNode(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Database CRUD
	srv.RegisterTool(ToolDef{
		Name:        "teleport.databases.create",
		Description: "Register a new database.",
		InputSchema: schema(map[string]any{
			"name":        strProp("Database name"),
			"protocol":    strProp("Database protocol (postgres, mysql, etc.)"),
			"uri":         strProp("Database URI (host:port)"),
			"labels_json": strProp("Labels as JSON object (optional)"),
		}, []string{"name", "protocol", "uri"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		labels := map[string]string{}
		if lj := strArg(args, "labels_json"); lj != "" {
			_ = json.Unmarshal([]byte(lj), &labels)
		}
		data, err := a.CreateDatabase(ctx, strArg(args, "name"), strArg(args, "protocol"), strArg(args, "uri"), labels)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.databases.delete",
		Description: "Delete a registered database.",
		InputSchema: schema(map[string]any{"name": strProp("Database name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.DeleteDatabase(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// App CRUD
	srv.RegisterTool(ToolDef{
		Name:        "teleport.apps.create",
		Description: "Register a new application.",
		InputSchema: schema(map[string]any{
			"name":        strProp("App name"),
			"uri":         strProp("App URI"),
			"public_addr": strProp("Public address (optional)"),
			"labels_json": strProp("Labels as JSON object (optional)"),
		}, []string{"name", "uri"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		labels := map[string]string{}
		if lj := strArg(args, "labels_json"); lj != "" {
			_ = json.Unmarshal([]byte(lj), &labels)
		}
		data, err := a.CreateApp(ctx, strArg(args, "name"), strArg(args, "uri"), strArg(args, "public_addr"), labels)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.apps.delete",
		Description: "Delete a registered application.",
		InputSchema: schema(map[string]any{"name": strProp("App name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.DeleteApp(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	// Kube CRUD
	srv.RegisterTool(ToolDef{
		Name:        "teleport.kube.create",
		Description: "Register a new Kubernetes cluster.",
		InputSchema: schema(map[string]any{
			"name":        strProp("Cluster name"),
			"labels_json": strProp("Labels as JSON object (optional)"),
		}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		labels := map[string]string{}
		if lj := strArg(args, "labels_json"); lj != "" {
			_ = json.Unmarshal([]byte(lj), &labels)
		}
		data, err := a.CreateKubeCluster(ctx, strArg(args, "name"), labels)
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})

	srv.RegisterTool(ToolDef{
		Name:        "teleport.kube.delete",
		Description: "Delete a registered Kubernetes cluster.",
		InputSchema: schema(map[string]any{"name": strProp("Cluster name")}, []string{"name"}),
	}, func(ctx context.Context, args map[string]any) ([]ContentBlock, error) {
		data, err := a.DeleteKubeCluster(ctx, strArg(args, "name"))
		if err != nil {
			return toolError(err), nil
		}
		var result any
		_ = json.Unmarshal(data, &result)
		return toolResult(result), nil
	})
}

// errorf is a local alias to avoid importing fmt in every closure.
func errorf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}
