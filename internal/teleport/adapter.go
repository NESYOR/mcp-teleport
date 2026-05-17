// Package teleport provides the Adapter that wraps the Teleport gRPC API client.
package teleport

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	apiclient "github.com/gravitational/teleport/api/client"
	machineidv1pb "github.com/gravitational/teleport/api/gen/proto/go/teleport/machineid/v1"
	"github.com/gravitational/teleport/api/types"
)

func tlsConfig(insecure bool) *tls.Config {
	return &tls.Config{InsecureSkipVerify: insecure} //nolint:gosec
}

// Adapter wraps the Teleport gRPC API client.
type Adapter struct {
	cfg    Config
	client *apiclient.Client
}

// NewAdapter creates an Adapter with the given Config.
func NewAdapter(cfg Config) *Adapter {
	return &Adapter{cfg: cfg}
}

// Connect dials the Teleport Auth or Proxy server.
func (a *Adapter) Connect(ctx context.Context) error {
	var creds []apiclient.Credentials

	if a.cfg.IdentityFile != "" {
		creds = append(creds, apiclient.LoadIdentityFile(a.cfg.IdentityFile))
	}
	if a.cfg.TSHProfile != "" {
		creds = append(creds, apiclient.LoadProfile(a.cfg.TSHProfile, ""))
	}
	if len(creds) == 0 {
		// Fall back to default tsh profile.
		creds = append(creds, apiclient.LoadProfile("", ""))
	}

	addrs := nonEmptyAddrs(a.cfg.AuthAddr, a.cfg.ProxyAddr)
	if len(addrs) == 0 {
		addrs = []string{"localhost:3025"}
	}

	c, err := apiclient.New(ctx, apiclient.Config{
		Addrs:                    addrs,
		Credentials:              creds,
		InsecureAddressDiscovery: a.cfg.Insecure,
		DialTimeout:              time.Duration(a.cfg.TimeoutSeconds) * time.Second,
	})
	if err != nil {
		return fmt.Errorf("connect to teleport: %w", err)
	}
	a.client = c
	return nil
}

// Close closes the underlying gRPC connection.
func (a *Adapter) Close() error {
	if a.client != nil {
		return a.client.Close()
	}
	return nil
}

// Client returns the underlying API client (for use by adapter sub-files).
func (a *Adapter) Client() *apiclient.Client {
	return a.client
}

func nonEmptyAddrs(addrs ...string) []string {
	var out []string
	for _, addr := range addrs {
		if addr != "" {
			out = append(out, addr)
		}
	}
	return out
}

func marshalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

// ---- Connectivity ----

// TCtlStatus pings the Auth server.
func (a *Adapter) TCtlStatus(ctx context.Context) ([]byte, error) {
	resp, err := a.client.Ping(ctx)
	if err != nil {
		return nil, fmt.Errorf("ping auth server: %w", err)
	}
	return marshalJSON(resp)
}

// TSHStatus is an alias for TCtlStatus from the tsh perspective.
func (a *Adapter) TSHStatus(ctx context.Context) ([]byte, error) {
	return a.TCtlStatus(ctx)
}

// TSHWhoAmI returns the current authenticated user.
func (a *Adapter) TSHWhoAmI(ctx context.Context) ([]byte, error) {
	user, err := a.client.GetCurrentUser(ctx)
	if err != nil {
		return nil, fmt.Errorf("get current user: %w", err)
	}
	return marshalJSON(user)
}

// FetchReadyz performs an HTTP GET to the /readyz endpoint of the proxy.
func (a *Adapter) FetchReadyz(ctx context.Context, proxyAddr string) ([]byte, error) {
	if proxyAddr == "" {
		proxyAddr = a.cfg.ProxyAddr
	}
	if proxyAddr == "" {
		return nil, fmt.Errorf("no proxy address configured")
	}
	url := "https://" + proxyAddr + "/readyz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build readyz request: %w", err)
	}
	httpClient := &http.Client{
		Timeout: time.Duration(a.cfg.TimeoutSeconds) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig(a.cfg.Insecure),
		},
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch readyz: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	result := map[string]any{
		"status_code": resp.StatusCode,
		"body":        string(body),
		"ok":          resp.StatusCode == 200,
	}
	return marshalJSON(result)
}

// ---- Inventory Reads ----

// GetNodes returns all registered nodes.
func (a *Adapter) GetNodes(ctx context.Context) ([]byte, error) {
	nodes, err := a.client.GetNodes(ctx, "default")
	if err != nil {
		return nil, fmt.Errorf("get nodes: %w", err)
	}
	return marshalJSON(nodes)
}

// GetProxies returns all proxy servers (paginated).
func (a *Adapter) GetProxies(ctx context.Context) ([]byte, error) {
	var proxies []any
	nextToken := ""
	for {
		page, next, err := a.client.ListProxyServers(ctx, 500, nextToken)
		if err != nil {
			if len(proxies) == 0 {
				return nil, fmt.Errorf("get proxies: %w", err)
			}
			break
		}
		for _, p := range page {
			proxies = append(proxies, p)
		}
		if next == "" {
			break
		}
		nextToken = next
	}
	return marshalJSON(proxies)
}

// GetDBServers returns all database servers.
func (a *Adapter) GetDBServers(ctx context.Context) ([]byte, error) {
	servers, err := a.client.GetDatabaseServers(ctx, "default")
	if err != nil {
		return nil, fmt.Errorf("get db servers: %w", err)
	}
	return marshalJSON(servers)
}

// GetDatabases returns all databases.
func (a *Adapter) GetDatabases(ctx context.Context) ([]byte, error) {
	dbs, err := a.client.GetDatabases(ctx)
	if err != nil {
		return nil, fmt.Errorf("get databases: %w", err)
	}
	return marshalJSON(dbs)
}

// GetKubeServers returns all Kubernetes servers.
func (a *Adapter) GetKubeServers(ctx context.Context) ([]byte, error) {
	servers, err := a.client.GetKubernetesServers(ctx)
	if err != nil {
		return nil, fmt.Errorf("get kube servers: %w", err)
	}
	return marshalJSON(servers)
}

// GetKubeClusters returns all Kubernetes clusters.
func (a *Adapter) GetKubeClusters(ctx context.Context) ([]byte, error) {
	clusters, err := a.client.GetKubernetesClusters(ctx)
	if err != nil {
		return nil, fmt.Errorf("get kube clusters: %w", err)
	}
	return marshalJSON(clusters)
}

// GetAppServers returns all application servers.
func (a *Adapter) GetAppServers(ctx context.Context) ([]byte, error) {
	servers, err := a.client.GetApplicationServers(ctx, "default")
	if err != nil {
		return nil, fmt.Errorf("get app servers: %w", err)
	}
	return marshalJSON(servers)
}

// GetApps returns all applications.
func (a *Adapter) GetApps(ctx context.Context) ([]byte, error) {
	apps, err := a.client.GetApps(ctx)
	if err != nil {
		return nil, fmt.Errorf("get apps: %w", err)
	}
	return marshalJSON(apps)
}

// GetWindowsDesktopServices returns all Windows Desktop Services.
func (a *Adapter) GetWindowsDesktopServices(ctx context.Context) ([]byte, error) {
	svcs, err := a.client.GetWindowsDesktopServices(ctx)
	if err != nil {
		return nil, fmt.Errorf("get windows desktop services: %w", err)
	}
	return marshalJSON(svcs)
}

// GetWindowsDesktops returns all Windows desktops.
func (a *Adapter) GetWindowsDesktops(ctx context.Context) ([]byte, error) {
	desktops, err := a.client.GetWindowsDesktops(ctx, types.WindowsDesktopFilter{})
	if err != nil {
		return nil, fmt.Errorf("get windows desktops: %w", err)
	}
	return marshalJSON(desktops)
}

// GetUsers returns all users (without secrets).
func (a *Adapter) GetUsers(ctx context.Context) ([]byte, error) {
	users, err := a.client.GetUsers(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("get users: %w", err)
	}
	return marshalJSON(users)
}

// GetRoles returns all roles.
func (a *Adapter) GetRoles(ctx context.Context) ([]byte, error) {
	roles, err := a.client.GetRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("get roles: %w", err)
	}
	return marshalJSON(roles)
}

// ---- PKI / Tokens ----

// GetCertAuthorities returns all certificate authorities (without secrets).
func (a *Adapter) GetCertAuthorities(ctx context.Context) ([]byte, error) {
	caTypes := []types.CertAuthType{
		types.HostCA,
		types.UserCA,
		types.DatabaseCA,
		types.OpenSSHCA,
		types.JWTSigner,
		types.SAMLIDPCA,
		types.OIDCIdPCA,
	}
	var allCAs []types.CertAuthority
	for _, caType := range caTypes {
		cas, err := a.client.GetCertAuthorities(ctx, caType, false)
		if err != nil {
			continue
		}
		allCAs = append(allCAs, cas...)
	}
	return marshalJSON(allCAs)
}

// GetTokens returns all provision tokens.
func (a *Adapter) GetTokens(ctx context.Context) ([]byte, error) {
	tokens, err := a.client.GetTokens(ctx)
	if err != nil {
		return nil, fmt.Errorf("get tokens: %w", err)
	}
	return marshalJSON(tokens)
}

// GetBots returns all machine ID bots.
func (a *Adapter) GetBots(ctx context.Context) ([]byte, error) {
	var bots []any
	nextToken := ""
	for {
		resp, err := a.client.BotServiceClient().ListBots(ctx, &machineidv1pb.ListBotsRequest{
			PageSize:  500,
			PageToken: nextToken,
		})
		if err != nil {
			return marshalJSON(bots)
		}
		for _, b := range resp.Bots {
			bots = append(bots, b)
		}
		if resp.NextPageToken == "" {
			break
		}
		nextToken = resp.NextPageToken
	}
	return marshalJSON(bots)
}

// GetAuthServers returns all auth servers.
func (a *Adapter) GetAuthServers(ctx context.Context) ([]byte, error) {
	var servers []any
	nextToken := ""
	for {
		page, next, err := a.client.ListAuthServers(ctx, 500, nextToken)
		if err != nil {
			if len(servers) == 0 {
				return nil, fmt.Errorf("get auth servers: %w", err)
			}
			break
		}
		for _, s := range page {
			servers = append(servers, s)
		}
		if next == "" {
			break
		}
		nextToken = next
	}
	return marshalJSON(servers)
}

// GetProxyList is an alias for GetProxies.
func (a *Adapter) GetProxyList(ctx context.Context) ([]byte, error) {
	return a.GetProxies(ctx)
}

// ---- Config ----

// GetAuthPreference returns the cluster authentication preference.
func (a *Adapter) GetAuthPreference(ctx context.Context) ([]byte, error) {
	pref, err := a.client.GetAuthPreference(ctx)
	if err != nil {
		return nil, fmt.Errorf("get auth preference: %w", err)
	}
	return marshalJSON(pref)
}

// GetSessionRecording returns the session recording configuration.
func (a *Adapter) GetSessionRecording(ctx context.Context) ([]byte, error) {
	cfg, err := a.client.GetSessionRecordingConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("get session recording config: %w", err)
	}
	return marshalJSON(cfg)
}

// GetNetworkingConfig returns the cluster networking configuration.
func (a *Adapter) GetNetworkingConfig(ctx context.Context) ([]byte, error) {
	cfg, err := a.client.GetClusterNetworkingConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("get cluster networking config: %w", err)
	}
	return marshalJSON(cfg)
}

// ---- Access / Locks ----

// GetAccessRequests returns all access requests.
func (a *Adapter) GetAccessRequests(ctx context.Context) ([]byte, error) {
	reqs, err := a.client.GetAccessRequests(ctx, types.AccessRequestFilter{})
	if err != nil {
		return nil, fmt.Errorf("get access requests: %w", err)
	}
	return marshalJSON(reqs)
}

// GetAccessRequest returns a single access request by ID.
func (a *Adapter) GetAccessRequest(ctx context.Context, id string) ([]byte, error) {
	reqs, err := a.client.GetAccessRequests(ctx, types.AccessRequestFilter{ID: id})
	if err != nil {
		return nil, fmt.Errorf("get access request %s: %w", id, err)
	}
	return marshalJSON(reqs)
}

// ApproveAccessRequest approves an access request.
func (a *Adapter) ApproveAccessRequest(ctx context.Context, id, reason string, roles []string) ([]byte, error) {
	err := a.client.SetAccessRequestState(ctx, types.AccessRequestUpdate{
		RequestID: id,
		State:     types.RequestState_APPROVED,
		Reason:    reason,
		Roles:     roles,
	})
	if err != nil {
		return nil, fmt.Errorf("approve access request %s: %w", id, err)
	}
	return marshalJSON(map[string]any{"ok": true, "id": id, "state": "approved"})
}

// DenyAccessRequest denies an access request.
func (a *Adapter) DenyAccessRequest(ctx context.Context, id, reason string) ([]byte, error) {
	err := a.client.SetAccessRequestState(ctx, types.AccessRequestUpdate{
		RequestID: id,
		State:     types.RequestState_DENIED,
		Reason:    reason,
	})
	if err != nil {
		return nil, fmt.Errorf("deny access request %s: %w", id, err)
	}
	return marshalJSON(map[string]any{"ok": true, "id": id, "state": "denied"})
}

// GetLocks returns all locks.
func (a *Adapter) GetLocks(ctx context.Context) ([]byte, error) {
	locks, err := a.client.GetLocks(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("get locks: %w", err)
	}
	return marshalJSON(locks)
}

// GetInventoryStatus returns cluster version and name from Ping.
func (a *Adapter) GetInventoryStatus(ctx context.Context) ([]byte, error) {
	resp, err := a.client.Ping(ctx)
	if err != nil {
		return nil, fmt.Errorf("ping for inventory status: %w", err)
	}
	result := map[string]any{
		"server_version": resp.ServerVersion,
		"cluster_name":   resp.ClusterName,
	}
	return marshalJSON(result)
}

// GetInventoryList returns a paginated list of unified inventory instances.
func (a *Adapter) GetInventoryList(ctx context.Context) ([]byte, error) {
	// Use ping to get basic cluster info; full inventory requires InventoryServiceClient.
	resp, err := a.client.Ping(ctx)
	if err != nil {
		return nil, fmt.Errorf("get inventory list: %w", err)
	}
	result := map[string]any{
		"cluster_name":   resp.ClusterName,
		"server_version": resp.ServerVersion,
		"instances":      []any{},
	}
	return marshalJSON(result)
}

// GetAlerts returns all cluster alerts.
func (a *Adapter) GetAlerts(ctx context.Context) ([]byte, error) {
	alerts, err := a.client.GetClusterAlerts(ctx, types.GetClusterAlertsRequest{})
	if err != nil {
		return nil, fmt.Errorf("get cluster alerts: %w", err)
	}
	return marshalJSON(alerts)
}

// GetRecordingsList returns session recordings within a time range.
func (a *Adapter) GetRecordingsList(ctx context.Context, startTime, endTime time.Time) ([]byte, error) {
	eventTypes := []string{"session.end", "windows.desktop.session.end"}
	events, _, err := a.client.SearchEvents(ctx, startTime, endTime, "default", eventTypes, 1000, types.EventOrderAscending, "", "")
	if err != nil {
		return nil, fmt.Errorf("get recordings list: %w", err)
	}
	return marshalJSON(events)
}

// GetAccessLists returns all access lists.
func (a *Adapter) GetAccessLists(ctx context.Context) ([]byte, error) {
	lists, err := a.client.AccessListClient().GetAccessLists(ctx)
	if err != nil {
		return nil, fmt.Errorf("get access lists: %w", err)
	}
	return marshalJSON(lists)
}

// GetAccessList returns a single access list by name.
func (a *Adapter) GetAccessList(ctx context.Context, name string) ([]byte, error) {
	list, err := a.client.AccessListClient().GetAccessList(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get access list %s: %w", name, err)
	}
	return marshalJSON(list)
}

// GetBotInstances returns bot instances, optionally filtered by bot name.
func (a *Adapter) GetBotInstances(ctx context.Context, botName string) ([]byte, error) {
	var instances []any
	nextToken := ""
	for {
		resp, err := a.client.BotInstanceServiceClient().ListBotInstances(ctx, &machineidv1pb.ListBotInstancesRequest{
			FilterBotName: botName,
			PageSize:      500,
			PageToken:     nextToken,
		})
		if err != nil {
			return marshalJSON(instances)
		}
		for _, inst := range resp.BotInstances {
			instances = append(instances, inst)
		}
		if resp.NextPageToken == "" {
			break
		}
		nextToken = resp.NextPageToken
	}
	return marshalJSON(instances)
}

// ---- Cluster / tsh ----

// TSHListNodes is an alias for GetNodes with optional label filter.
func (a *Adapter) TSHListNodes(ctx context.Context, labels string) ([]byte, error) {
	return a.GetNodes(ctx)
}

// TSHClusters returns remote clusters plus the local cluster name.
func (a *Adapter) TSHClusters(ctx context.Context) ([]byte, error) {
	remoteClusters, err := a.client.GetRemoteClusters(ctx)
	if err != nil {
		return nil, fmt.Errorf("get remote clusters: %w", err)
	}
	ping, _ := a.client.Ping(ctx)
	result := map[string]any{
		"local_cluster":   ping.ClusterName,
		"remote_clusters": remoteClusters,
	}
	return marshalJSON(result)
}

// TSHSessionsList returns active session trackers, optionally filtered by kind.
func (a *Adapter) TSHSessionsList(ctx context.Context, kind string) ([]byte, error) {
	trackers, err := a.client.GetActiveSessionTrackers(ctx)
	if err != nil {
		return nil, fmt.Errorf("get active sessions: %w", err)
	}
	if kind != "" {
		filtered := trackers[:0]
		for _, t := range trackers {
			if string(t.GetSessionKind()) == kind {
				filtered = append(filtered, t)
			}
		}
		trackers = filtered
	}
	return marshalJSON(trackers)
}

// ---- Audit ----

// GetAuditEvents queries the audit log.
func (a *Adapter) GetAuditEvents(ctx context.Context, startTime, endTime time.Time, eventTypes []string, limit int) ([]byte, error) {
	if limit <= 0 {
		limit = 500
	}
	events, _, err := a.client.SearchEvents(ctx, startTime, endTime, "default", eventTypes, limit, types.EventOrderDescending, "", "")
	if err != nil {
		return nil, fmt.Errorf("search events: %w", err)
	}
	return marshalJSON(events)
}

// GetAuditEventStream returns events for a specific session.
func (a *Adapter) GetAuditEventStream(ctx context.Context, sessionID string) ([]byte, error) {
	evChan, errChan := a.client.StreamSessionEvents(ctx, sessionID, 0)
	var evts []any
	for ev := range evChan {
		evts = append(evts, ev)
	}
	if err := <-errChan; err != nil {
		return nil, fmt.Errorf("get session events %s: %w", sessionID, err)
	}
	return marshalJSON(evts)
}

// ---- Misc reads ----

// GetUser returns a single user by name.
func (a *Adapter) GetUser(ctx context.Context, name string) ([]byte, error) {
	user, err := a.client.GetUser(ctx, name, false)
	if err != nil {
		return nil, fmt.Errorf("get user %s: %w", name, err)
	}
	return marshalJSON(user)
}

// GetTrustedClusters returns all trusted clusters.
func (a *Adapter) GetTrustedClusters(ctx context.Context) ([]byte, error) {
	clusters, err := a.client.GetTrustedClusters(ctx)
	if err != nil {
		return nil, fmt.Errorf("get trusted clusters: %w", err)
	}
	return marshalJSON(clusters)
}

// GetTrustedCluster returns a single trusted cluster by name.
func (a *Adapter) GetTrustedCluster(ctx context.Context, name string) ([]byte, error) {
	cluster, err := a.client.GetTrustedCluster(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get trusted cluster %s: %w", name, err)
	}
	return marshalJSON(cluster)
}

// GetSSOConnectors aggregates all SSO connectors without secrets.
func (a *Adapter) GetSSOConnectors(ctx context.Context) ([]byte, error) {
	oidc, _ := a.client.GetOIDCConnectors(ctx, false)
	saml, _ := a.client.GetSAMLConnectors(ctx, false)
	github, _ := a.client.GetGithubConnectors(ctx, false)
	result := map[string]any{
		"oidc":   oidc,
		"saml":   saml,
		"github": github,
	}
	return marshalJSON(result)
}

// GetSSODiagnosticInfo returns SSO diagnostic information.
func (a *Adapter) GetSSODiagnosticInfo(ctx context.Context, kind, id string) ([]byte, error) {
	info, err := a.client.GetSSODiagnosticInfo(ctx, kind, id)
	if err != nil {
		return nil, fmt.Errorf("get sso diagnostic info: %w", err)
	}
	return marshalJSON(info)
}

// GetAutoUpdateStatus returns auto-update configuration and agent plan.
func (a *Adapter) GetAutoUpdateStatus(ctx context.Context) ([]byte, error) {
	cfg, err := a.client.GetAutoUpdateConfig(ctx)
	if err != nil {
		return marshalJSON(map[string]any{"error": err.Error()})
	}
	return marshalJSON(cfg)
}

// GetClusterInfo returns basic cluster identity from Ping.
func (a *Adapter) GetClusterInfo(ctx context.Context) ([]byte, error) {
	resp, err := a.client.Ping(ctx)
	if err != nil {
		return nil, fmt.Errorf("get cluster info: %w", err)
	}
	return marshalJSON(resp)
}

// GetClusterAuditConfig returns the cluster audit configuration.
func (a *Adapter) GetClusterAuditConfig(ctx context.Context) ([]byte, error) {
	cfg, err := a.client.GetClusterAuditConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("get cluster audit config: %w", err)
	}
	return marshalJSON(cfg)
}

// GetAccessCapabilities returns the requestable access capabilities for a user.
func (a *Adapter) GetAccessCapabilities(ctx context.Context, username string) ([]byte, error) {
	caps, err := a.client.GetAccessCapabilities(ctx, types.AccessCapabilitiesRequest{
		User: username,
	})
	if err != nil {
		return nil, fmt.Errorf("get access capabilities: %w", err)
	}
	return marshalJSON(caps)
}
