package normalize

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"mcp-teleport-analyzer/internal/models"
)

// ---- Users ----

type userSpec struct {
	Roles           []string              `json:"roles"`
	Traits          map[string][]string   `json:"traits"`
	Status          userStatus            `json:"status"`
	CreatedBy       userCreatedBy         `json:"created_by"`
	GithubIdentities []any                `json:"github_identities"`
	SAMLIdentities   []any                `json:"saml_identities"`
	OIDCIdentities   []any                `json:"oidc_identities"`
}

type userStatus struct {
	IsLocked bool   `json:"is_locked"`
	LockExpiry string `json:"lock_expiry"`
	LockedMessage string `json:"locked_message"`
}

type userCreatedBy struct {
	User  userRef `json:"user"`
	Time  string  `json:"time"`
}

type userRef struct {
	Name string `json:"name"`
}

// Users parses a JSON list of Teleport user resources.
func Users(raw []byte) ([]models.UserInfo, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	var users []models.UserInfo
	for _, res := range resources {
		var spec userSpec
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &spec)
		}

		authType := "local"
		if len(spec.GithubIdentities) > 0 {
			authType = "github"
		} else if len(spec.SAMLIdentities) > 0 {
			authType = "saml"
		} else if len(spec.OIDCIdentities) > 0 {
			authType = "oidc"
		}

		status := "active"
		if spec.Status.IsLocked {
			status = "locked"
		}

		users = append(users, models.UserInfo{
			Name:      res.Metadata.Name,
			Roles:     spec.Roles,
			Traits:    spec.Traits,
			CreatedAt: spec.CreatedBy.Time,
			Status:    status,
			AuthType:  authType,
		})
	}
	return users, nil
}

// ---- Roles ----

type roleSpecRaw struct {
	Allow   json.RawMessage `json:"allow"`
	Deny    json.RawMessage `json:"deny"`
	Options json.RawMessage `json:"options"`
}

type roleAllow struct {
	Logins         []string            `json:"logins"`
	NodeLabels     map[string][]string `json:"node_labels"`
	Rules          []roleRule          `json:"rules"`
	WindowsDesktopLogins []string      `json:"windows_desktop_logins"`
	KubeGroups     []string            `json:"kubernetes_groups"`
	KubeUsers      []string            `json:"kubernetes_users"`
}

type roleRule struct {
	Resources []string `json:"resources"`
	Verbs     []string `json:"verbs"`
	Where     string   `json:"where"`
}

type roleOptions struct {
	MaxSessionTTL  string `json:"max_session_ttl"`
	ForwardAgent   bool   `json:"forward_agent"`
	SSHFileCopy    bool   `json:"ssh_file_copy"`
	RequireMFAType any    `json:"require_session_mfa"`
}

// Roles parses a JSON list of Teleport role resources.
func Roles(raw []byte) ([]models.RoleInfo, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	var roles []models.RoleInfo
	for _, res := range resources {
		var specRaw roleSpecRaw
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &specRaw)
		}

		var allow roleAllow
		if specRaw.Allow != nil {
			_ = json.Unmarshal(specRaw.Allow, &allow)
		}
		var deny roleAllow
		if specRaw.Deny != nil {
			_ = json.Unmarshal(specRaw.Deny, &deny)
		}
		var opts roleOptions
		if specRaw.Options != nil {
			_ = json.Unmarshal(specRaw.Options, &opts)
		}

		mfaType := ""
		if opts.RequireMFAType != nil {
			switch v := opts.RequireMFAType.(type) {
			case string:
				mfaType = v
			case float64:
				if v > 0 {
					mfaType = "session"
				}
			case bool:
				if v {
					mfaType = "session"
				}
			}
		}

		toRules := func(ra roleAllow) models.RoleRules {
			var rules []models.RoleRule
			for _, r := range ra.Rules {
				rules = append(rules, models.RoleRule{
					Resources: r.Resources,
					Verbs:     r.Verbs,
					Where:     r.Where,
				})
			}
			return models.RoleRules{
				Logins:     ra.Logins,
				NodeLabels: ra.NodeLabels,
				Rules:      rules,
			}
		}

		roles = append(roles, models.RoleInfo{
			Name:    res.Metadata.Name,
			Version: res.Version,
			Allow:   toRules(allow),
			Deny:    toRules(deny),
			Options: models.RoleOptions{
				MaxSessionTTL:  opts.MaxSessionTTL,
				RequireMFAType: mfaType,
				ForwardAgent:   opts.ForwardAgent,
				SSHFileCopy:    opts.SSHFileCopy,
			},
		})
	}
	return roles, nil
}

// ---- Tokens ----

type tokenSpec struct {
	Roles      []string `json:"roles"`
	JoinMethod string   `json:"join_method"`
}

type tokenMetaExpiry struct {
	Expires string `json:"expires"`
}

// Tokens parses a JSON list of Teleport provision token resources.
func Tokens(raw []byte) (*models.TokensSummary, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	summary := &models.TokensSummary{}
	for _, res := range resources {
		var spec tokenSpec
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &spec)
		}

		// Expiry lives in metadata.expires in Teleport resources.
		var metaRaw map[string]any
		_ = json.Unmarshal(raw, &metaRaw) // best-effort

		expires := ""
		if res.Spec != nil {
			// Re-parse the full resource to get metadata.expires
		}
		// Parse from the resource itself.
		_ = expires

		// Check for long-lived: no expiry AND non-trivial roles.
		hasExpiry := false
		if res.Metadata.Name != "" {
			// Some tokens have expiry in metadata.
		}

		botRoles := map[string]bool{"Bot": true, "Discovery": true, "Kube": true}
		longLived := !hasExpiry
		if longLived {
			allBot := true
			for _, role := range spec.Roles {
				if !botRoles[role] {
					allBot = false
					break
				}
			}
			if allBot && len(spec.Roles) > 0 {
				longLived = false
			}
		}

		token := models.TokenInfo{
			Name:       res.Metadata.Name,
			Roles:      spec.Roles,
			JoinMethod: spec.JoinMethod,
			Expires:    expires,
			IsStatic:   spec.JoinMethod == "" || spec.JoinMethod == "token",
			LongLived:  longLived,
		}
		if longLived {
			summary.LongLived++
		}
		summary.Tokens = append(summary.Tokens, token)
	}
	summary.Total = len(summary.Tokens)
	return summary, nil
}

// ---- CertAuthorities ----

type caSpec struct {
	Type        string        `json:"type"`
	ClusterName string        `json:"cluster_name"`
	ActiveKeys  caKeySet      `json:"active_keys"`
	AdditionalTrustedKeys caKeySet `json:"additional_trusted_keys"`
	Rotation    caRotation    `json:"rotation"`
}

type caKeySet struct {
	SSH  []any `json:"ssh"`
	TLS  []any `json:"tls"`
	JWT  []any `json:"jwt"`
}

type caRotation struct {
	State       string `json:"state"`
	Phase       string `json:"phase"`
	LastRotated string `json:"last_rotated"`
}

// CertAuthorities parses a JSON list of Teleport certificate authority resources.
func CertAuthorities(raw []byte) (models.CertAuthSummary, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	var summary models.CertAuthSummary
	for _, res := range resources {
		var spec caSpec
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &spec)
		}

		caType := spec.Type
		if caType == "" {
			caType = res.Metadata.Name
		}
		clusterName := spec.ClusterName
		if clusterName == "" {
			clusterName = res.Metadata.Namespace
		}

		activeKeys := len(spec.ActiveKeys.SSH) + len(spec.ActiveKeys.TLS) + len(spec.ActiveKeys.JWT)
		additionalKeys := len(spec.AdditionalTrustedKeys.SSH) + len(spec.AdditionalTrustedKeys.TLS) + len(spec.AdditionalTrustedKeys.JWT)

		summary = append(summary, models.CASummary{
			Type:           caType,
			ClusterName:    clusterName,
			ActiveKeys:     activeKeys,
			AdditionalKeys: additionalKeys,
			Rotation: models.CARot{
				State:       spec.Rotation.State,
				Phase:       spec.Rotation.Phase,
				LastRotated: spec.Rotation.LastRotated,
			},
		})
	}
	return summary, nil
}

// ---- AuditEvents ----

// AuditEvents parses a JSONL or JSON array of Teleport audit events.
func AuditEvents(raw []byte) (*models.AuditSummary, error) {
	summary := &models.AuditSummary{
		ByType: map[string]int{},
	}

	raw = trimSpace(raw)
	if len(raw) == 0 {
		return summary, nil
	}

	var events []json.RawMessage

	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &events); err != nil {
			return nil, fmt.Errorf("parse audit events array: %w", err)
		}
	} else {
		// JSONL
		scanner := bytes.Split(raw, []byte("\n"))
		for _, line := range scanner {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			events = append(events, json.RawMessage(line))
		}
	}

	for _, raw := range events {
		var ev struct {
			EventType string `json:"event"`
			Code      string `json:"code"`
			Time      string `json:"time"`
			User      string `json:"user"`
			ServerID  string `json:"server_id"`
			SessionID string `json:"sid"`
			Login     string `json:"login"`
			Namespace string `json:"namespace"`
			Addr      string `json:"addr"`
		}
		if err := json.Unmarshal(raw, &ev); err != nil {
			continue
		}

		ae := models.AuditEvent{
			EventType: ev.EventType,
			Code:      ev.Code,
			Time:      ev.Time,
			User:      ev.User,
			ServerID:  ev.ServerID,
			SessionID: ev.SessionID,
			Login:     ev.Login,
			Namespace: ev.Namespace,
			Addr:      ev.Addr,
		}
		summary.Events = append(summary.Events, ae)
		summary.Total++
		summary.ByType[ev.EventType]++

		lower := strings.ToLower(ev.EventType)
		if strings.Contains(lower, "session") {
			summary.Sessions++
		}
		if strings.Contains(lower, "exec") || strings.Contains(lower, "command") {
			summary.Commands++
		}
		if strings.Contains(lower, "login") && strings.Contains(lower, "fail") {
			summary.FailedLogins++
		}
		if ev.Code == "T1007W" || ev.Code == "T1000W" {
			summary.FailedLogins++
		}
	}

	return summary, nil
}

// ---- GenericConfig ----

// GenericConfig unmarshals arbitrary JSON into a map.
func GenericConfig(raw []byte) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return m, nil
}

// ---- InventoryStatus ----

// InventoryStatus parses a ping/inventory map response.
func InventoryStatus(raw []byte) (*models.InventoryStatus, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse inventory status: %w", err)
	}
	status := &models.InventoryStatus{}
	if v, ok := m["server_version"].(string); ok {
		status.ServerVersion = v
	}
	if v, ok := m["cluster_name"].(string); ok {
		status.ClusterName = v
	}
	return status, nil
}

// ---- InventoryList ----

type inventoryItem struct {
	ServerID  string   `json:"server_id"`
	Version   string   `json:"version"`
	Services  []string `json:"services"`
	LastSeen  string   `json:"last_seen"`
	Hostname  string   `json:"hostname"`
}

// InventoryList parses a list of unified inventory instances.
func InventoryList(raw []byte) (*models.InventoryList, error) {
	var items []inventoryItem
	if err := json.Unmarshal(raw, &items); err != nil {
		// Try wrapped format.
		var wrapped struct {
			Items []inventoryItem `json:"instances"`
		}
		if err2 := json.Unmarshal(raw, &wrapped); err2 != nil {
			return nil, fmt.Errorf("parse inventory list: %w", err)
		}
		items = wrapped.Items
	}

	inv := &models.InventoryList{}
	for _, item := range items {
		name := item.Hostname
		if name == "" {
			name = item.ServerID
		}
		inv.Instances = append(inv.Instances, models.InventoryInstance{
			Name:     name,
			Version:  item.Version,
			Services: item.Services,
			LastSeen: item.LastSeen,
		})
	}
	inv.Total = len(inv.Instances)
	return inv, nil
}

// ---- TSHStatus ----

// TSHStatus parses a tsh status / ping response.
func TSHStatus(raw []byte) (*models.StatusResult, error) {
	var m struct {
		Active struct {
			ProfileURL  string   `json:"profile_url"`
			Username    string   `json:"username"`
			Cluster     string   `json:"cluster"`
			Roles       []string `json:"roles"`
			Logins      []string `json:"logins"`
			ValidUntil  string   `json:"valid_until"`
			Extensions  []string `json:"extensions"`
		} `json:"active"`
		// Also handle flat ping response.
		Username    string   `json:"username"`
		ClusterName string   `json:"cluster_name"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse tsh status: %w", err)
	}

	sr := &models.StatusResult{}
	if m.Active.Username != "" {
		sr.Username = m.Active.Username
		sr.ClusterName = m.Active.Cluster
		sr.Roles = m.Active.Roles
		sr.Logins = m.Active.Logins
	} else {
		sr.Username = m.Username
		sr.ClusterName = m.ClusterName
	}
	return sr, nil
}

// ---- AccessRequests ----

type accessRequestResource struct {
	Metadata resourceMeta `json:"metadata"`
	Spec     struct {
		User        string   `json:"user"`
		Roles       []string `json:"roles"`
		State       int      `json:"state"`
		RequestReason string `json:"request_reason"`
		Expires     string   `json:"expires"`
	} `json:"spec"`
}

// AccessRequests parses a JSON list of Teleport access request resources.
func AccessRequests(raw []byte) (*models.AccessRequestsResult, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	result := &models.AccessRequestsResult{}
	for _, res := range resources {
		var spec struct {
			User          string   `json:"user"`
			Roles         []string `json:"roles"`
			State         int      `json:"state"`
			RequestReason string   `json:"request_reason"`
			Expires       string   `json:"expires"`
			Created       string   `json:"creation_time"`
		}
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &spec)
		}

		stateStr := accessRequestState(spec.State)
		ar := models.AccessRequest{
			ID:      res.Metadata.Name,
			User:    spec.User,
			Roles:   spec.Roles,
			State:   stateStr,
			Reason:  spec.RequestReason,
			Created: spec.Created,
			Expires: spec.Expires,
		}
		result.Requests = append(result.Requests, ar)
		result.Total++
		switch stateStr {
		case "PENDING":
			result.Pending++
		case "APPROVED":
			result.Approved++
		case "DENIED":
			result.Denied++
		}
	}
	return result, nil
}

func accessRequestState(state int) string {
	switch state {
	case 0:
		return "NONE"
	case 1:
		return "PENDING"
	case 2:
		return "APPROVED"
	case 3:
		return "DENIED"
	default:
		return fmt.Sprintf("STATE_%d", state)
	}
}

// ---- Locks ----

// Locks parses a JSON list of Teleport lock resources.
func Locks(raw []byte) (*models.LocksResult, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	result := &models.LocksResult{}
	for _, res := range resources {
		var spec struct {
			Target  map[string]string `json:"target"`
			Message string            `json:"message"`
			Expires string            `json:"expires"`
		}
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &spec)
		}

		target := ""
		for k, v := range spec.Target {
			if v != "" {
				target = k + ":" + v
				break
			}
		}

		result.Locks = append(result.Locks, models.Lock{
			Name:    res.Metadata.Name,
			Target:  target,
			Message: spec.Message,
			Expires: spec.Expires,
		})
		result.Total++
	}
	return result, nil
}
