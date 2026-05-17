package models

import "time"

// Severity levels for findings.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// ToolResult is the standard envelope returned by every MCP tool handler.
type ToolResult struct {
	OK       bool     `json:"ok"`
	Data     any      `json:"data,omitempty"`
	Raw      string   `json:"raw,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	Error    string   `json:"error,omitempty"`
}

// Finding represents a single security or health finding.
type Finding struct {
	ID          string   `json:"id"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Evidence    []string `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`
	Resource    string   `json:"resource,omitempty"`
}

// --- Nodes ---

type NodeInfo struct {
	Name            string            `json:"name"`
	Hostname        string            `json:"hostname"`
	Addr            string            `json:"addr"`
	Version         string            `json:"version"`
	Labels          map[string]string `json:"labels,omitempty"`
	LastHeartbeat   string            `json:"last_heartbeat,omitempty"`
	HeartbeatStale  bool              `json:"heartbeat_stale"`
	Connected       bool              `json:"connected"`
	SubKind         string            `json:"sub_kind,omitempty"`
}

type NodesInventory struct {
	Total       int        `json:"total"`
	Stale       int        `json:"stale"`
	Nodes       []NodeInfo `json:"nodes"`
	VersionSkew []string   `json:"version_skew,omitempty"`
}

// --- Proxies ---

type ProxyInfo struct {
	Name      string   `json:"name"`
	Addr      string   `json:"addr"`
	Version   string   `json:"version"`
	Connected bool     `json:"connected"`
	Listeners []string `json:"listeners,omitempty"`
}

type ProxiesInventory struct {
	Total   int         `json:"total"`
	Proxies []ProxyInfo `json:"proxies"`
}

// --- Databases ---

type DatabaseInfo struct {
	Name     string            `json:"name"`
	Protocol string            `json:"protocol"`
	URI      string            `json:"uri"`
	Labels   map[string]string `json:"labels,omitempty"`
	Healthy  bool              `json:"healthy"`
}

type DBServerInfo struct {
	Name      string         `json:"name"`
	Hostname  string         `json:"hostname"`
	Version   string         `json:"version"`
	Labels    map[string]string `json:"labels,omitempty"`
	Connected bool           `json:"connected"`
	Databases []DatabaseInfo `json:"databases,omitempty"`
}

type DatabasesInventory struct {
	TotalServers   int            `json:"total_servers"`
	TotalDatabases int            `json:"total_databases"`
	Servers        []DBServerInfo `json:"servers"`
}

// --- Kubernetes ---

type KubeClusterInfo struct {
	Name    string            `json:"name"`
	Labels  map[string]string `json:"labels,omitempty"`
	Healthy bool              `json:"healthy"`
	Version string            `json:"version,omitempty"`
}

type KubeServerInfo struct {
	Name     string            `json:"name"`
	Hostname string            `json:"hostname"`
	Version  string            `json:"version"`
	Labels   map[string]string `json:"labels,omitempty"`
	Clusters []KubeClusterInfo `json:"clusters,omitempty"`
}

type KubeInventory struct {
	TotalServers  int              `json:"total_servers"`
	TotalClusters int              `json:"total_clusters"`
	Servers       []KubeServerInfo `json:"servers"`
}

// --- Apps ---

type AppInfo struct {
	Name        string            `json:"name"`
	URI         string            `json:"uri"`
	PublicAddr  string            `json:"public_addr,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Description string            `json:"description,omitempty"`
}

type AppServerInfo struct {
	Name     string    `json:"name"`
	Hostname string    `json:"hostname"`
	Version  string    `json:"version"`
	Apps     []AppInfo `json:"apps,omitempty"`
}

type AppsInventory struct {
	TotalServers int             `json:"total_servers"`
	TotalApps    int             `json:"total_apps"`
	Servers      []AppServerInfo `json:"servers"`
}

// --- Windows Desktops ---

type DesktopInfo struct {
	Name   string            `json:"name"`
	Addr   string            `json:"addr"`
	Labels map[string]string `json:"labels,omitempty"`
	OS     string            `json:"os,omitempty"`
}

type DesktopSvcInfo struct {
	Name     string        `json:"name"`
	Addr     string        `json:"addr"`
	Version  string        `json:"version"`
	Desktops []DesktopInfo `json:"desktops,omitempty"`
}

type WindowsInventory struct {
	TotalServices int              `json:"total_services"`
	TotalDesktops int              `json:"total_desktops"`
	Services      []DesktopSvcInfo `json:"services"`
}

// --- Users and Roles ---

type UserInfo struct {
	Name     string            `json:"name"`
	Roles    []string          `json:"roles,omitempty"`
	Traits   map[string][]string `json:"traits,omitempty"`
	CreatedAt string           `json:"created_at,omitempty"`
	Status   string            `json:"status,omitempty"`
	AuthType string            `json:"auth_type,omitempty"`
}

type RoleRule struct {
	Resources []string `json:"resources,omitempty"`
	Verbs     []string `json:"verbs,omitempty"`
	Where     string   `json:"where,omitempty"`
}

type RoleOptions struct {
	MaxSessionTTL    string `json:"max_session_ttl,omitempty"`
	RequireMFAType   string `json:"require_mfa_type,omitempty"`
	ForwardAgent     bool   `json:"forward_agent,omitempty"`
	SSHFileCopy      bool   `json:"ssh_file_copy,omitempty"`
}

type RoleRules struct {
	Logins     []string            `json:"logins,omitempty"`
	NodeLabels map[string][]string `json:"node_labels,omitempty"`
	Rules      []RoleRule          `json:"rules,omitempty"`
}

type RoleInfo struct {
	Name    string      `json:"name"`
	Version string      `json:"version,omitempty"`
	Allow   RoleRules   `json:"allow"`
	Deny    RoleRules   `json:"deny"`
	Options RoleOptions `json:"options"`
}

type UsersRolesInventory struct {
	Users      []UserInfo `json:"users"`
	Roles      []RoleInfo `json:"roles"`
	TotalUsers int        `json:"total_users"`
	TotalRoles int        `json:"total_roles"`
}

// --- PKI / CAs ---

type CARot struct {
	State       string `json:"state,omitempty"`
	Phase       string `json:"phase,omitempty"`
	LastRotated string `json:"last_rotated,omitempty"`
}

type CASummary struct {
	Type           string `json:"type"`
	ClusterName    string `json:"cluster_name"`
	ActiveKeys     int    `json:"active_keys"`
	AdditionalKeys int    `json:"additional_keys"`
	Rotation       CARot  `json:"rotation"`
}

type CertAuthSummary []CASummary

// --- Tokens ---

type TokenInfo struct {
	Name       string   `json:"name"`
	Roles      []string `json:"roles,omitempty"`
	JoinMethod string   `json:"join_method,omitempty"`
	Expires    string   `json:"expires,omitempty"`
	IsStatic   bool     `json:"is_static"`
	LongLived  bool     `json:"long_lived"`
}

type TokensSummary struct {
	Total     int         `json:"total"`
	LongLived int         `json:"long_lived"`
	Tokens    []TokenInfo `json:"tokens"`
}

// --- Audit ---

type AuditEvent struct {
	EventType string         `json:"event_type"`
	Code      string         `json:"code,omitempty"`
	Time      string         `json:"time,omitempty"`
	User      string         `json:"user,omitempty"`
	ServerID  string         `json:"server_id,omitempty"`
	SessionID string         `json:"session_id,omitempty"`
	Login     string         `json:"login,omitempty"`
	Namespace string         `json:"namespace,omitempty"`
	Addr      string         `json:"addr,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type AuditSummary struct {
	Total        int              `json:"total"`
	ByType       map[string]int   `json:"by_type,omitempty"`
	Sessions     int              `json:"sessions"`
	Commands     int              `json:"commands"`
	FailedLogins int              `json:"failed_logins"`
	Events       []AuditEvent     `json:"events,omitempty"`
}

// --- Access Requests ---

type AccessRequest struct {
	ID      string   `json:"id"`
	User    string   `json:"user"`
	Roles   []string `json:"roles,omitempty"`
	State   string   `json:"state"`
	Reason  string   `json:"reason,omitempty"`
	Created string   `json:"created,omitempty"`
	Expires string   `json:"expires,omitempty"`
	Reviews []string `json:"reviews,omitempty"`
}

type AccessRequestsResult struct {
	Total    int             `json:"total"`
	Pending  int             `json:"pending"`
	Approved int             `json:"approved"`
	Denied   int             `json:"denied"`
	Requests []AccessRequest `json:"requests"`
}

// --- Locks ---

type Lock struct {
	Name    string `json:"name"`
	Target  string `json:"target"`
	Message string `json:"message,omitempty"`
	Expires string `json:"expires,omitempty"`
}

type LocksResult struct {
	Total int    `json:"total"`
	Locks []Lock `json:"locks"`
}

// --- Inventory ---

type InventoryStatus struct {
	ServerVersion  string         `json:"server_version"`
	ClusterName    string         `json:"cluster_name"`
	TotalInstances int            `json:"total_instances"`
	ByService      map[string]int `json:"by_service,omitempty"`
	ByVersion      map[string]int `json:"by_version,omitempty"`
}

type InventoryInstance struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	Services []string `json:"services,omitempty"`
	LastSeen string   `json:"last_seen,omitempty"`
}

type InventoryList struct {
	Total     int                 `json:"total"`
	Instances []InventoryInstance `json:"instances"`
}

// --- Alerts ---

type ClusterAlert struct {
	Name     string            `json:"name"`
	Message  string            `json:"message"`
	Severity string            `json:"severity"`
	Labels   map[string]string `json:"labels,omitempty"`
	Created  string            `json:"created,omitempty"`
	Expires  string            `json:"expires,omitempty"`
}

type AlertsSummary struct {
	Total  int            `json:"total"`
	Alerts []ClusterAlert `json:"alerts"`
}

// --- Recordings ---

type Recording struct {
	SessionID string   `json:"session_id"`
	Start     string   `json:"start,omitempty"`
	End       string   `json:"end,omitempty"`
	Duration  string   `json:"duration,omitempty"`
	User      string   `json:"user,omitempty"`
	Login     string   `json:"login,omitempty"`
	Nodes     []string `json:"nodes,omitempty"`
	Kind      string   `json:"kind,omitempty"`
}

type RecordingsSummary struct {
	Total      int         `json:"total"`
	Recordings []Recording `json:"recordings"`
}

// --- Access Lists ---

type AccessListInfo struct {
	Name          string   `json:"name"`
	Title         string   `json:"title,omitempty"`
	Members       []string `json:"members,omitempty"`
	OwnershipMode string   `json:"ownership_mode,omitempty"`
}

type AccessListsSummary struct {
	Total int              `json:"total"`
	Lists []AccessListInfo `json:"lists"`
}

// --- Bot Instances ---

type BotInstance struct {
	BotName            string `json:"bot_name"`
	InstanceID         string `json:"instance_id"`
	AuthServerVersion  string `json:"auth_server_version,omitempty"`
	Hostname           string `json:"hostname,omitempty"`
}

type BotInstancesSummary struct {
	Total     int           `json:"total"`
	Instances []BotInstance `json:"instances"`
}

// --- Cluster Config ---

type ClusterConfig struct {
	AuthPreference    map[string]any `json:"auth_preference,omitempty"`
	SessionRecording  map[string]any `json:"session_recording,omitempty"`
	Networking        map[string]any `json:"networking,omitempty"`
}

type ClusterMetrics struct {
	TotalNodes   int `json:"total_nodes"`
	StaleNodes   int `json:"stale_nodes"`
	TotalProxies int `json:"total_proxies"`
	TotalUsers   int `json:"total_users"`
	TotalRoles   int `json:"total_roles"`
}

type ClusterHealthReport struct {
	GeneratedAt   string         `json:"generated_at"`
	OverallHealth string         `json:"overall_health"`
	Findings      []Finding      `json:"findings"`
	Metrics       ClusterMetrics `json:"metrics"`
}

// --- RBAC ---

type RBACRiskReport struct {
	ScannedRoles int       `json:"scanned_roles"`
	ScannedUsers int       `json:"scanned_users"`
	Findings     []Finding `json:"findings"`
}

// --- Access Diagnosis ---

type AccessDiagnosisStep struct {
	Step   string `json:"step"`
	Result string `json:"result"`
	Detail string `json:"detail,omitempty"`
}

type AccessDiagnosis struct {
	Username        string                `json:"username"`
	ResourceName    string                `json:"resource_name"`
	ResourceType    string                `json:"resource_type"`
	AccessGranted   bool                  `json:"access_granted"`
	Steps           []AccessDiagnosisStep `json:"steps"`
	ActiveLocks     []Lock                `json:"active_locks,omitempty"`
	PendingRequests []AccessRequest       `json:"pending_requests,omitempty"`
}

// --- Status / Session ---

type StatusResult struct {
	Username    string    `json:"username,omitempty"`
	ClusterName string    `json:"cluster_name,omitempty"`
	Roles       []string  `json:"roles,omitempty"`
	Logins      []string  `json:"logins,omitempty"`
	ValidUntil  time.Time `json:"valid_until,omitempty"`
	Extensions  []string  `json:"extensions,omitempty"`
}
