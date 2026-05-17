// Package normalize parses raw JSON from the Teleport API into typed model structs.
package normalize

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"mcp-teleport-analyzer/internal/models"
)

// teleportResource mirrors the Teleport "kind/version/metadata/spec/status" envelope.
type teleportResource struct {
	Kind     string          `json:"kind"`
	Version  string          `json:"version"`
	Metadata resourceMeta    `json:"metadata"`
	Spec     json.RawMessage `json:"spec"`
	Status   json.RawMessage `json:"status"`
}

type resourceMeta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
}

// unmarshalResources handles both a JSON array and a single JSON object.
func unmarshalResources(data []byte) ([]teleportResource, error) {
	data = trimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}
	if data[0] == '[' {
		var list []teleportResource
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, fmt.Errorf("unmarshal resource list: %w", err)
		}
		return list, nil
	}
	var single teleportResource
	if err := json.Unmarshal(data, &single); err != nil {
		return nil, fmt.Errorf("unmarshal single resource: %w", err)
	}
	return []teleportResource{single}, nil
}

func trimSpace(b []byte) []byte {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return b[i:]
}

// parseTime attempts to parse a time string from the Teleport API.
func parseTime(s string) (time.Time, error) {
	formats := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05Z",
	}
	for _, f := range formats {
		if t, err := time.Parse(f, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("cannot parse time: %q", s)
}

// ---- Nodes ----

type nodeSpec struct {
	Hostname        string            `json:"hostname"`
	Addr            string            `json:"addr"`
	TeleportVersion string            `json:"teleport_version"`
	Labels          map[string]string `json:"labels"`
	SubKind         string            `json:"sub_kind"`
	CmdLabels       map[string]any    `json:"cmd_labels"`
}

type nodeStatus struct {
	LastHeartbeat string `json:"last_heartbeat"`
}

// Nodes parses a JSON list of Teleport node resources.
func Nodes(raw []byte) (*models.NodesInventory, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	inv := &models.NodesInventory{}
	versionSet := map[string]struct{}{}

	for _, res := range resources {
		var spec nodeSpec
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &spec)
		}

		var status nodeStatus
		if res.Status != nil {
			_ = json.Unmarshal(res.Status, &status)
		}

		labels := res.Metadata.Labels
		if labels == nil {
			labels = spec.Labels
		}

		stale := false
		if status.LastHeartbeat != "" {
			if t, err := parseTime(status.LastHeartbeat); err == nil {
				stale = time.Since(t) > 2*time.Minute
			}
		}

		version := spec.TeleportVersion
		if version != "" {
			versionSet[version] = struct{}{}
		}

		node := models.NodeInfo{
			Name:           res.Metadata.Name,
			Hostname:       spec.Hostname,
			Addr:           spec.Addr,
			Version:        version,
			Labels:         labels,
			LastHeartbeat:  status.LastHeartbeat,
			HeartbeatStale: stale,
			Connected:      !stale,
			SubKind:        res.Kind,
		}
		if node.SubKind == "" {
			node.SubKind = spec.SubKind
		}
		if stale {
			inv.Stale++
		}
		inv.Nodes = append(inv.Nodes, node)
	}

	inv.Total = len(inv.Nodes)

	if len(versionSet) > 1 {
		for v := range versionSet {
			inv.VersionSkew = append(inv.VersionSkew, v)
		}
	}

	return inv, nil
}

// ---- Proxies ----

type proxySpec struct {
	Addr            string   `json:"addr"`
	TeleportVersion string   `json:"teleport_version"`
	PublicAddr      string   `json:"public_addr"`
	KubernetesAddr  string   `json:"kubernetes_addr"`
	SSHListeners    []string `json:"ssh_listeners"`
}

// Proxies parses a JSON list of Teleport proxy server resources.
func Proxies(raw []byte) (*models.ProxiesInventory, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	inv := &models.ProxiesInventory{}
	for _, res := range resources {
		var spec proxySpec
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &spec)
		}

		var listeners []string
		if spec.PublicAddr != "" {
			listeners = append(listeners, "public:"+spec.PublicAddr)
		}
		if spec.KubernetesAddr != "" {
			listeners = append(listeners, "kube:"+spec.KubernetesAddr)
		}
		listeners = append(listeners, spec.SSHListeners...)

		inv.Proxies = append(inv.Proxies, models.ProxyInfo{
			Name:      res.Metadata.Name,
			Addr:      spec.Addr,
			Version:   spec.TeleportVersion,
			Connected: true,
			Listeners: listeners,
		})
	}
	inv.Total = len(inv.Proxies)
	return inv, nil
}

// ---- Databases ----

type dbServerSpec struct {
	Hostname        string            `json:"hostname"`
	TeleportVersion string            `json:"teleport_version"`
	Labels          map[string]string `json:"labels"`
}

type dbSpec struct {
	Protocol string `json:"protocol"`
	URI      string `json:"uri"`
}

// Databases parses db_servers and db resources and joins them.
func Databases(srvRaw, dbRaw []byte) (*models.DatabasesInventory, error) {
	srvRes, err := unmarshalResources(srvRaw)
	if err != nil {
		return nil, fmt.Errorf("parse db servers: %w", err)
	}
	dbRes, err := unmarshalResources(dbRaw)
	if err != nil {
		return nil, fmt.Errorf("parse databases: %w", err)
	}

	// Build database lookup by name.
	dbByName := map[string]models.DatabaseInfo{}
	for _, r := range dbRes {
		var spec dbSpec
		if r.Spec != nil {
			_ = json.Unmarshal(r.Spec, &spec)
		}
		dbByName[r.Metadata.Name] = models.DatabaseInfo{
			Name:     r.Metadata.Name,
			Protocol: spec.Protocol,
			URI:      spec.URI,
			Labels:   r.Metadata.Labels,
			Healthy:  true,
		}
	}

	inv := &models.DatabasesInventory{}
	for _, r := range srvRes {
		var spec dbServerSpec
		if r.Spec != nil {
			_ = json.Unmarshal(r.Spec, &spec)
		}
		srv := models.DBServerInfo{
			Name:      r.Metadata.Name,
			Hostname:  spec.Hostname,
			Version:   spec.TeleportVersion,
			Labels:    spec.Labels,
			Connected: true,
		}
		// Attach any databases that belong to this server by name prefix.
		for name, db := range dbByName {
			if strings.HasPrefix(name, r.Metadata.Name) || r.Metadata.Name == name {
				srv.Databases = append(srv.Databases, db)
				inv.TotalDatabases++
			}
		}
		inv.Servers = append(inv.Servers, srv)
	}
	// Add any databases not matched to a server.
	for _, db := range dbByName {
		matched := false
		for _, srv := range inv.Servers {
			for _, d := range srv.Databases {
				if d.Name == db.Name {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			if len(inv.Servers) == 0 {
				inv.Servers = append(inv.Servers, models.DBServerInfo{Name: "unknown", Databases: []models.DatabaseInfo{db}})
			} else {
				inv.Servers[0].Databases = append(inv.Servers[0].Databases, db)
			}
			inv.TotalDatabases++
		}
	}
	inv.TotalServers = len(inv.Servers)
	return inv, nil
}

// ---- Kubernetes ----

type kubeServerSpec struct {
	Hostname        string            `json:"hostname"`
	TeleportVersion string            `json:"teleport_version"`
	Labels          map[string]string `json:"labels"`
}

type kubeClusterSpec struct {
	// Kubernetes clusters don't have a lot in spec.
}

// Kubernetes parses kube_servers and kube_cluster resources.
func Kubernetes(srvRaw, clRaw []byte) (*models.KubeInventory, error) {
	srvRes, err := unmarshalResources(srvRaw)
	if err != nil {
		return nil, fmt.Errorf("parse kube servers: %w", err)
	}
	clRes, err := unmarshalResources(clRaw)
	if err != nil {
		return nil, fmt.Errorf("parse kube clusters: %w", err)
	}

	clByName := map[string]models.KubeClusterInfo{}
	for _, r := range clRes {
		clByName[r.Metadata.Name] = models.KubeClusterInfo{
			Name:    r.Metadata.Name,
			Labels:  r.Metadata.Labels,
			Healthy: true,
		}
	}

	inv := &models.KubeInventory{}
	for _, r := range srvRes {
		var spec kubeServerSpec
		if r.Spec != nil {
			_ = json.Unmarshal(r.Spec, &spec)
		}
		srv := models.KubeServerInfo{
			Name:     r.Metadata.Name,
			Hostname: spec.Hostname,
			Version:  spec.TeleportVersion,
			Labels:   spec.Labels,
		}
		for _, cl := range clByName {
			srv.Clusters = append(srv.Clusters, cl)
			inv.TotalClusters++
		}
		inv.Servers = append(inv.Servers, srv)
	}
	inv.TotalServers = len(inv.Servers)
	return inv, nil
}

// ---- Apps ----

type appServerSpec struct {
	Hostname        string            `json:"hostname"`
	TeleportVersion string            `json:"teleport_version"`
	Labels          map[string]string `json:"labels"`
}

type appSpec struct {
	URI         string            `json:"uri"`
	PublicAddr  string            `json:"public_addr"`
	Description string            `json:"description"`
	Labels      map[string]string `json:"labels"`
}

// Apps parses app_servers and apps resources.
func Apps(srvRaw, appRaw []byte) (*models.AppsInventory, error) {
	srvRes, err := unmarshalResources(srvRaw)
	if err != nil {
		return nil, fmt.Errorf("parse app servers: %w", err)
	}
	appRes, err := unmarshalResources(appRaw)
	if err != nil {
		return nil, fmt.Errorf("parse apps: %w", err)
	}

	appByName := map[string]models.AppInfo{}
	for _, r := range appRes {
		var spec appSpec
		if r.Spec != nil {
			_ = json.Unmarshal(r.Spec, &spec)
		}
		labels := r.Metadata.Labels
		if labels == nil {
			labels = spec.Labels
		}
		appByName[r.Metadata.Name] = models.AppInfo{
			Name:        r.Metadata.Name,
			URI:         spec.URI,
			PublicAddr:  spec.PublicAddr,
			Labels:      labels,
			Description: spec.Description,
		}
	}

	inv := &models.AppsInventory{}
	for _, r := range srvRes {
		var spec appServerSpec
		if r.Spec != nil {
			_ = json.Unmarshal(r.Spec, &spec)
		}
		srv := models.AppServerInfo{
			Name:     r.Metadata.Name,
			Hostname: spec.Hostname,
			Version:  spec.TeleportVersion,
		}
		for _, app := range appByName {
			srv.Apps = append(srv.Apps, app)
			inv.TotalApps++
		}
		inv.Servers = append(inv.Servers, srv)
	}
	inv.TotalServers = len(inv.Servers)
	return inv, nil
}

// ---- Windows Desktops ----

type desktopSvcSpec struct {
	Addr            string `json:"addr"`
	TeleportVersion string `json:"teleport_version"`
}

type desktopSpec struct {
	Addr   string `json:"addr"`
	Domain string `json:"domain"`
	OS     string `json:"os"`
}

// WindowsDesktops parses windows_desktop_services and windows_desktops resources.
func WindowsDesktops(svcRaw, deskRaw []byte) (*models.WindowsInventory, error) {
	svcRes, err := unmarshalResources(svcRaw)
	if err != nil {
		return nil, fmt.Errorf("parse desktop services: %w", err)
	}
	deskRes, err := unmarshalResources(deskRaw)
	if err != nil {
		return nil, fmt.Errorf("parse desktops: %w", err)
	}

	desks := make([]models.DesktopInfo, 0, len(deskRes))
	for _, r := range deskRes {
		var spec desktopSpec
		if r.Spec != nil {
			_ = json.Unmarshal(r.Spec, &spec)
		}
		desks = append(desks, models.DesktopInfo{
			Name:   r.Metadata.Name,
			Addr:   spec.Addr,
			Labels: r.Metadata.Labels,
			OS:     spec.OS,
		})
	}

	inv := &models.WindowsInventory{}
	for _, r := range svcRes {
		var spec desktopSvcSpec
		if r.Spec != nil {
			_ = json.Unmarshal(r.Spec, &spec)
		}
		svc := models.DesktopSvcInfo{
			Name:     r.Metadata.Name,
			Addr:     spec.Addr,
			Version:  spec.TeleportVersion,
			Desktops: desks,
		}
		inv.TotalDesktops += len(desks)
		inv.Services = append(inv.Services, svc)
	}
	inv.TotalServices = len(inv.Services)
	return inv, nil
}
