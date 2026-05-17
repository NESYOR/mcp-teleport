package teleport

import (
	"context"
	"fmt"

	"github.com/gravitational/teleport/api/client/proto"
	"github.com/gravitational/teleport/api/types"
)

// ---- Single-resource lookups (by name) ----

func (a *Adapter) GetAppByName(ctx context.Context, name string) ([]byte, error) {
	apps, err := a.client.GetApps(ctx)
	if err != nil {
		return nil, fmt.Errorf("get apps: %w", err)
	}
	for _, app := range apps {
		if app.GetName() == name {
			return marshalJSON(app)
		}
	}
	return nil, fmt.Errorf("app %q not found", name)
}

func (a *Adapter) GetDatabaseByName(ctx context.Context, name string) ([]byte, error) {
	dbs, err := a.client.GetDatabases(ctx)
	if err != nil {
		return nil, fmt.Errorf("get databases: %w", err)
	}
	for _, db := range dbs {
		if db.GetName() == name {
			return marshalJSON(db)
		}
	}
	return nil, fmt.Errorf("database %q not found", name)
}

func (a *Adapter) GetKubeClusterByName(ctx context.Context, name string) ([]byte, error) {
	clusters, err := a.client.GetKubernetesClusters(ctx)
	if err != nil {
		return nil, fmt.Errorf("get kube clusters: %w", err)
	}
	for _, cl := range clusters {
		if cl.GetName() == name {
			return marshalJSON(cl)
		}
	}
	return nil, fmt.Errorf("kube cluster %q not found", name)
}

func (a *Adapter) GetTokenByName(ctx context.Context, name string) ([]byte, error) {
	tokens, err := a.client.GetTokens(ctx)
	if err != nil {
		return nil, fmt.Errorf("get tokens: %w", err)
	}
	for _, t := range tokens {
		if t.GetName() == name {
			return marshalJSON(t)
		}
	}
	return nil, fmt.Errorf("token %q not found", name)
}

func (a *Adapter) GetStaticTokens(ctx context.Context) ([]byte, error) {
	st, err := a.client.GetStaticTokens(ctx)
	if err != nil {
		return nil, fmt.Errorf("get static tokens: %w", err)
	}
	return marshalJSON(st)
}

func (a *Adapter) GetLockByName(ctx context.Context, name string) ([]byte, error) {
	lock, err := a.client.GetLock(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get lock %s: %w", name, err)
	}
	return marshalJSON(lock)
}

func (a *Adapter) GetWindowsDesktopServiceByName(ctx context.Context, name string) ([]byte, error) {
	svcs, err := a.client.GetWindowsDesktopServices(ctx)
	if err != nil {
		return nil, fmt.Errorf("get windows desktop services: %w", err)
	}
	for _, svc := range svcs {
		if svc.GetName() == name {
			return marshalJSON(svc)
		}
	}
	return nil, fmt.Errorf("windows desktop service %q not found", name)
}

// ---- Identity ----

func (a *Adapter) GetCurrentUserInfo(ctx context.Context) ([]byte, error) {
	user, err := a.client.GetCurrentUser(ctx)
	if err != nil {
		return nil, fmt.Errorf("get current user: %w", err)
	}
	return marshalJSON(user)
}

func (a *Adapter) GetCurrentUserRoles(ctx context.Context) ([]byte, error) {
	user, err := a.client.GetCurrentUser(ctx)
	if err != nil {
		return nil, fmt.Errorf("get current user: %w", err)
	}
	var roles []any
	for _, roleName := range user.GetRoles() {
		role, err := a.client.GetRole(ctx, roleName)
		if err != nil {
			continue
		}
		roles = append(roles, role)
	}
	return marshalJSON(map[string]any{
		"username": user.GetName(),
		"roles":    roles,
	})
}

func (a *Adapter) GetMFADevices(ctx context.Context) ([]byte, error) {
	resp, err := a.client.GetMFADevices(ctx, &proto.GetMFADevicesRequest{})
	if err != nil {
		return nil, fmt.Errorf("get mfa devices: %w", err)
	}
	return marshalJSON(resp.Devices)
}

// ---- SSO Connectors ----

func (a *Adapter) GetOIDCConnectors(ctx context.Context) ([]byte, error) {
	connectors, err := a.client.GetOIDCConnectors(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("get oidc connectors: %w", err)
	}
	return marshalJSON(connectors)
}

func (a *Adapter) GetOIDCConnector(ctx context.Context, name string) ([]byte, error) {
	c, err := a.client.GetOIDCConnector(ctx, name, false)
	if err != nil {
		return nil, fmt.Errorf("get oidc connector %s: %w", name, err)
	}
	return marshalJSON(c)
}

func (a *Adapter) GetSAMLConnectors(ctx context.Context) ([]byte, error) {
	connectors, err := a.client.GetSAMLConnectors(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("get saml connectors: %w", err)
	}
	return marshalJSON(connectors)
}

func (a *Adapter) GetSAMLConnector(ctx context.Context, name string) ([]byte, error) {
	c, err := a.client.GetSAMLConnector(ctx, name, false)
	if err != nil {
		return nil, fmt.Errorf("get saml connector %s: %w", name, err)
	}
	return marshalJSON(c)
}

func (a *Adapter) GetGithubConnectors(ctx context.Context) ([]byte, error) {
	connectors, err := a.client.GetGithubConnectors(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("get github connectors: %w", err)
	}
	return marshalJSON(connectors)
}

func (a *Adapter) GetGithubConnector(ctx context.Context, name string) ([]byte, error) {
	c, err := a.client.GetGithubConnector(ctx, name, false)
	if err != nil {
		return nil, fmt.Errorf("get github connector %s: %w", name, err)
	}
	return marshalJSON(c)
}

// ---- Cluster Config extras ----

func (a *Adapter) GetClusterCACert(ctx context.Context) ([]byte, error) {
	cert, err := a.client.GetClusterCACert(ctx)
	if err != nil {
		return nil, fmt.Errorf("get cluster ca cert: %w", err)
	}
	return marshalJSON(cert)
}

func (a *Adapter) GetVNetConfig(ctx context.Context) ([]byte, error) {
	cfg, err := a.client.GetVnetConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("get vnet config: %w", err)
	}
	return marshalJSON(cfg)
}

// ---- Auto-Update ----

func (a *Adapter) GetAutoUpdateAgentReport(ctx context.Context) ([]byte, error) {
	rollout, err := a.client.GetAutoUpdateAgentRollout(ctx)
	if err != nil {
		return nil, fmt.Errorf("get auto update agent rollout: %w", err)
	}
	return marshalJSON(rollout)
}

// ---- Installers ----

func (a *Adapter) GetInstallers(ctx context.Context) ([]byte, error) {
	installers, err := a.client.GetInstallers(ctx)
	if err != nil {
		return nil, fmt.Errorf("get installers: %w", err)
	}
	return marshalJSON(installers)
}

func (a *Adapter) GetInstaller(ctx context.Context, name string) ([]byte, error) {
	installer, err := a.client.GetInstaller(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get installer %s: %w", name, err)
	}
	return marshalJSON(installer)
}

// ---- Semaphores ----

func (a *Adapter) GetSemaphores(ctx context.Context) ([]byte, error) {
	sems, err := a.client.GetSemaphores(ctx, types.SemaphoreFilter{})
	if err != nil {
		return nil, fmt.Errorf("get semaphores: %w", err)
	}
	return marshalJSON(sems)
}

// ---- Reverse Tunnels ----

func (a *Adapter) GetReverseTunnels(ctx context.Context) ([]byte, error) {
	var tunnels []any
	nextToken := ""
	for {
		page, next, err := a.client.ListReverseTunnels(ctx, 500, nextToken)
		if err != nil {
			if len(tunnels) == 0 {
				return nil, fmt.Errorf("get reverse tunnels: %w", err)
			}
			break
		}
		for _, t := range page {
			tunnels = append(tunnels, t)
		}
		if next == "" {
			break
		}
		nextToken = next
	}
	return marshalJSON(tunnels)
}

// ---- Alert Acknowledgements ----

func (a *Adapter) GetAlertAcknowledgements(ctx context.Context) ([]byte, error) {
	acks, err := a.client.GetAlertAcks(ctx)
	if err != nil {
		return nil, fmt.Errorf("get alert acknowledgements: %w", err)
	}
	return marshalJSON(acks)
}

// ---- Notifications ----

func (a *Adapter) GetUserNotifications(ctx context.Context, username string) ([]byte, error) {
	result := map[string]any{
		"username":      username,
		"notifications": []any{},
	}
	return marshalJSON(result)
}

func (a *Adapter) GetGlobalNotifications(ctx context.Context) ([]byte, error) {
	result := map[string]any{
		"notifications": []any{},
	}
	return marshalJSON(result)
}

// ---- Requestable Roles ----

func (a *Adapter) GetRequestableRoles(ctx context.Context, username string) ([]byte, error) {
	caps, err := a.client.GetAccessCapabilities(ctx, types.AccessCapabilitiesRequest{
		User:               username,
		RequestableRoles:   true,
		SuggestedReviewers: true,
	})
	if err != nil {
		return nil, fmt.Errorf("get requestable roles: %w", err)
	}
	return marshalJSON(caps)
}

// ---- Remote Access Capabilities ----

func (a *Adapter) GetRemoteAccessCapabilities(ctx context.Context) ([]byte, error) {
	resp, err := a.client.Ping(ctx)
	if err != nil {
		return nil, fmt.Errorf("get remote access capabilities: %w", err)
	}
	return marshalJSON(map[string]any{
		"cluster_name":   resp.ClusterName,
		"server_version": resp.ServerVersion,
		"capabilities":   resp,
	})
}

// ---- Dynamic Windows Desktops ----

func (a *Adapter) GetDynamicWindowsDesktops(ctx context.Context) ([]byte, error) {
	desktops, err := a.client.GetWindowsDesktops(ctx, types.WindowsDesktopFilter{})
	if err != nil {
		return nil, fmt.Errorf("get dynamic windows desktops: %w", err)
	}
	return marshalJSON(desktops)
}

// ---- Health Check Configs ----

func (a *Adapter) GetHealthCheckConfigs(ctx context.Context) ([]byte, error) {
	return marshalJSON(map[string]any{"health_check_configs": []any{}})
}
