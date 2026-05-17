package teleport

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/gravitational/teleport/api/types"
)

// ---- Access Request mutations ----

// CreateAccessRequest creates a new access request for the current user.
func (a *Adapter) CreateAccessRequest(ctx context.Context, roles []string, reason string, maxDurationHours int) ([]byte, error) {
	user, err := a.client.GetCurrentUser(ctx)
	if err != nil {
		return nil, fmt.Errorf("get current user: %w", err)
	}

	req, err := types.NewAccessRequest("", user.GetName(), roles...)
	if err != nil {
		return nil, fmt.Errorf("build access request: %w", err)
	}
	req.SetRequestReason(reason)
	if maxDurationHours > 0 {
		req.SetMaxDuration(time.Now().Add(time.Duration(maxDurationHours) * time.Hour))
	}

	created, err := a.client.CreateAccessRequestV2(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("create access request: %w", err)
	}
	return marshalJSON(created)
}

// DeleteAccessRequest deletes an access request by ID.
func (a *Adapter) DeleteAccessRequest(ctx context.Context, id string) ([]byte, error) {
	if err := a.client.DeleteAccessRequest(ctx, id); err != nil {
		return nil, fmt.Errorf("delete access request %s: %w", id, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": id})
}

// SubmitAccessReview submits a review (approve or deny) for an access request.
func (a *Adapter) SubmitAccessReview(ctx context.Context, id, action, reason string) ([]byte, error) {
	var state types.RequestState
	switch action {
	case "approve":
		state = types.RequestState_APPROVED
	case "deny":
		state = types.RequestState_DENIED
	default:
		return nil, fmt.Errorf("invalid action %q: must be 'approve' or 'deny'", action)
	}

	review := types.AccessReview{
		ProposedState: state,
		Reason:        reason,
	}
	req, err := a.client.SubmitAccessReview(ctx, types.AccessReviewSubmission{
		RequestID: id,
		Review:    review,
	})
	if err != nil {
		return nil, fmt.Errorf("submit access review: %w", err)
	}
	return marshalJSON(req)
}

// ---- Trusted Clusters ----

func (a *Adapter) DeleteTrustedCluster(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteTrustedCluster(ctx, name); err != nil {
		return nil, fmt.Errorf("delete trusted cluster %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- SSO Connector deletes ----

func (a *Adapter) DeleteOIDCConnector(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteOIDCConnector(ctx, name); err != nil {
		return nil, fmt.Errorf("delete oidc connector %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

func (a *Adapter) DeleteSAMLConnector(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteSAMLConnector(ctx, name); err != nil {
		return nil, fmt.Errorf("delete saml connector %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

func (a *Adapter) DeleteGithubConnector(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteGithubConnector(ctx, name); err != nil {
		return nil, fmt.Errorf("delete github connector %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Resource updates ----

// UpdateApp fetches an app by name, applies spec JSON, and upserts it.
func (a *Adapter) UpdateApp(ctx context.Context, name string, spec json.RawMessage) ([]byte, error) {
	apps, err := a.client.GetApps(ctx)
	if err != nil {
		return nil, fmt.Errorf("get apps: %w", err)
	}
	for _, app := range apps {
		if app.GetName() == name {
			if err := json.Unmarshal(spec, app); err != nil {
				return nil, fmt.Errorf("apply spec: %w", err)
			}
			if err := a.client.UpdateApp(ctx, app); err != nil {
				return nil, fmt.Errorf("upsert app: %w", err)
			}
			return marshalJSON(map[string]any{"ok": true, "updated": name})
		}
	}
	return nil, fmt.Errorf("app %q not found", name)
}

// UpdateDatabase fetches a database by name, applies spec JSON, and upserts it.
func (a *Adapter) UpdateDatabase(ctx context.Context, name string, spec json.RawMessage) ([]byte, error) {
	dbs, err := a.client.GetDatabases(ctx)
	if err != nil {
		return nil, fmt.Errorf("get databases: %w", err)
	}
	for _, db := range dbs {
		if db.GetName() == name {
			if err := json.Unmarshal(spec, db); err != nil {
				return nil, fmt.Errorf("apply spec: %w", err)
			}
			if err := a.client.UpdateDatabase(ctx, db); err != nil {
				return nil, fmt.Errorf("upsert database: %w", err)
			}
			return marshalJSON(map[string]any{"ok": true, "updated": name})
		}
	}
	return nil, fmt.Errorf("database %q not found", name)
}

// UpdateKubeCluster fetches a kube cluster by name, applies spec JSON, and upserts it.
func (a *Adapter) UpdateKubeCluster(ctx context.Context, name string, spec json.RawMessage) ([]byte, error) {
	clusters, err := a.client.GetKubernetesClusters(ctx)
	if err != nil {
		return nil, fmt.Errorf("get kube clusters: %w", err)
	}
	for _, cl := range clusters {
		if cl.GetName() == name {
			if err := json.Unmarshal(spec, cl); err != nil {
				return nil, fmt.Errorf("apply spec: %w", err)
			}
			if err := a.client.UpdateKubernetesCluster(ctx, cl); err != nil {
				return nil, fmt.Errorf("upsert kube cluster: %w", err)
			}
			return marshalJSON(map[string]any{"ok": true, "updated": name})
		}
	}
	return nil, fmt.Errorf("kube cluster %q not found", name)
}

// UpdateRole fetches a role by name, applies spec JSON, and upserts it.
func (a *Adapter) UpdateRole(ctx context.Context, name string, spec json.RawMessage) ([]byte, error) {
	role, err := a.client.GetRole(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get role %s: %w", name, err)
	}
	if err := json.Unmarshal(spec, role); err != nil {
		return nil, fmt.Errorf("apply spec: %w", err)
	}
	if _, err := a.client.UpsertRole(ctx, role); err != nil {
		return nil, fmt.Errorf("upsert role: %w", err)
	}
	return marshalJSON(map[string]any{"ok": true, "updated": name})
}

// ---- Windows Desktop ----

func (a *Adapter) DeleteWindowsDesktop(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteWindowsDesktop(ctx, "", name); err != nil {
		return nil, fmt.Errorf("delete windows desktop %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Network Restrictions ----

func (a *Adapter) SetNetworkRestrictions(ctx context.Context, allowCIDRs, denyCIDRs []string) ([]byte, error) {
	restrictions := types.NewNetworkRestrictions()
	allow := make([]types.AddressCondition, len(allowCIDRs))
	for i, cidr := range allowCIDRs {
		allow[i] = types.AddressCondition{CIDR: cidr}
	}
	deny := make([]types.AddressCondition, len(denyCIDRs))
	for i, cidr := range denyCIDRs {
		deny[i] = types.AddressCondition{CIDR: cidr}
	}
	restrictions.SetAllow(allow)
	restrictions.SetDeny(deny)

	if err := a.client.SetNetworkRestrictions(ctx, restrictions); err != nil {
		return nil, fmt.Errorf("set network restrictions: %w", err)
	}
	return marshalJSON(map[string]any{"ok": true, "allow": allowCIDRs, "deny": denyCIDRs})
}

// ---- Alerts ----

func (a *Adapter) AcknowledgeAlert(ctx context.Context, alertID, reason string, ttl time.Duration) ([]byte, error) {
	if err := a.client.CreateAlertAck(ctx, types.AlertAcknowledgement{
		AlertID: alertID,
		Reason:  reason,
		Expires: time.Now().Add(ttl),
	}); err != nil {
		return nil, fmt.Errorf("acknowledge alert %s: %w", alertID, err)
	}
	return marshalJSON(map[string]any{"ok": true, "acknowledged": alertID})
}

func (a *Adapter) DeleteAlert(ctx context.Context, alertID string) ([]byte, error) {
	if err := a.client.DeleteClusterAlert(ctx, alertID); err != nil {
		return nil, fmt.Errorf("delete alert %s: %w", alertID, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": alertID})
}

// ---- User CRUD ----

func (a *Adapter) CreateUser(ctx context.Context, name string, roles []string, traits map[string][]string) ([]byte, error) {
	user, err := types.NewUser(name)
	if err != nil {
		return nil, fmt.Errorf("build user: %w", err)
	}
	user.SetRoles(roles)
	user.SetTraits(traits)
	created, err := a.client.CreateUser(ctx, user)
	if err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}
	return marshalJSON(created)
}

func (a *Adapter) UpdateUser(ctx context.Context, name string, roles []string, traits map[string][]string) ([]byte, error) {
	user, err := a.client.GetUser(ctx, name, false)
	if err != nil {
		return nil, fmt.Errorf("get user %s: %w", name, err)
	}
	if roles != nil {
		user.SetRoles(roles)
	}
	if traits != nil {
		user.SetTraits(traits)
	}
	updated, err := a.client.UpdateUser(ctx, user)
	if err != nil {
		return nil, fmt.Errorf("update user %s: %w", name, err)
	}
	return marshalJSON(updated)
}

func (a *Adapter) DeleteUser(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteUser(ctx, name); err != nil {
		return nil, fmt.Errorf("delete user %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Role CRUD ----

func (a *Adapter) CreateRole(ctx context.Context, name string, spec json.RawMessage) ([]byte, error) {
	role, err := types.NewRole(name, types.RoleSpecV6{})
	if err != nil {
		return nil, fmt.Errorf("build role: %w", err)
	}
	if err := json.Unmarshal(spec, role); err != nil {
		return nil, fmt.Errorf("apply spec: %w", err)
	}
	created, err := a.client.UpsertRole(ctx, role)
	if err != nil {
		return nil, fmt.Errorf("create role: %w", err)
	}
	return marshalJSON(created)
}

func (a *Adapter) DeleteRole(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteRole(ctx, name); err != nil {
		return nil, fmt.Errorf("delete role %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Token CRUD ----

func (a *Adapter) CreateToken(ctx context.Context, roles []string, ttlHours int, joinMethod string) ([]byte, error) {
	token, err := types.NewProvisionToken("", types.SystemRoles(rolesSliceToSystemRoles(roles)), time.Now().Add(time.Duration(ttlHours)*time.Hour))
	if err != nil {
		return nil, fmt.Errorf("build token: %w", err)
	}
	if joinMethod != "" {
		if tv2, ok := token.(*types.ProvisionTokenV2); ok {
			tv2.Spec.JoinMethod = types.JoinMethod(joinMethod)
		}
	}
	if err := a.client.CreateToken(ctx, token); err != nil {
		return nil, fmt.Errorf("create token: %w", err)
	}
	return marshalJSON(token)
}

func (a *Adapter) DeleteToken(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteToken(ctx, name); err != nil {
		return nil, fmt.Errorf("delete token %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Lock CRUD ----

func (a *Adapter) CreateLock(ctx context.Context, targetType, targetValue, message string, ttlHours int) ([]byte, error) {
	target := types.LockTarget{}
	switch targetType {
	case "user":
		target.User = targetValue
	case "role":
		target.Role = targetValue
	case "node":
		target.ServerID = targetValue
	case "mfa_device":
		target.MFADevice = targetValue
	case "login":
		target.Login = targetValue
	default:
		target.User = targetValue
	}
	var expires time.Time
	if ttlHours > 0 {
		expires = time.Now().Add(time.Duration(ttlHours) * time.Hour)
	}
	lock, err := types.NewLock("", types.LockSpecV2{
		Target:  target,
		Message: message,
		Expires: &expires,
	})
	if err != nil {
		return nil, fmt.Errorf("build lock: %w", err)
	}
	if err := a.client.UpsertLock(ctx, lock); err != nil {
		return nil, fmt.Errorf("create lock: %w", err)
	}
	return marshalJSON(lock)
}

func (a *Adapter) DeleteLock(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteLock(ctx, name); err != nil {
		return nil, fmt.Errorf("delete lock %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Node delete ----

func (a *Adapter) DeleteNode(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteNode(ctx, "default", name); err != nil {
		return nil, fmt.Errorf("delete node %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Database CRUD ----

func (a *Adapter) CreateDatabase(ctx context.Context, name, protocol, uri string, labels map[string]string) ([]byte, error) {
	db, err := types.NewDatabaseV3(types.Metadata{
		Name:   name,
		Labels: labels,
	}, types.DatabaseSpecV3{
		Protocol: protocol,
		URI:      uri,
	})
	if err != nil {
		return nil, fmt.Errorf("build database: %w", err)
	}
	if err := a.client.CreateDatabase(ctx, db); err != nil {
		return nil, fmt.Errorf("create database: %w", err)
	}
	return marshalJSON(db)
}

func (a *Adapter) DeleteDatabase(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteDatabase(ctx, name); err != nil {
		return nil, fmt.Errorf("delete database %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- App CRUD ----

func (a *Adapter) CreateApp(ctx context.Context, name, uri, publicAddr string, labels map[string]string) ([]byte, error) {
	app, err := types.NewAppV3(types.Metadata{
		Name:   name,
		Labels: labels,
	}, types.AppSpecV3{
		URI:        uri,
		PublicAddr: publicAddr,
	})
	if err != nil {
		return nil, fmt.Errorf("build app: %w", err)
	}
	if err := a.client.CreateApp(ctx, app); err != nil {
		return nil, fmt.Errorf("create app: %w", err)
	}
	return marshalJSON(app)
}

func (a *Adapter) DeleteApp(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteApp(ctx, name); err != nil {
		return nil, fmt.Errorf("delete app %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Kube CRUD ----

func (a *Adapter) CreateKubeCluster(ctx context.Context, name string, labels map[string]string) ([]byte, error) {
	cl, err := types.NewKubernetesClusterV3(types.Metadata{
		Name:   name,
		Labels: labels,
	}, types.KubernetesClusterSpecV3{})
	if err != nil {
		return nil, fmt.Errorf("build kube cluster: %w", err)
	}
	if err := a.client.CreateKubernetesCluster(ctx, cl); err != nil {
		return nil, fmt.Errorf("create kube cluster: %w", err)
	}
	return marshalJSON(cl)
}

func (a *Adapter) DeleteKubeCluster(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteKubernetesCluster(ctx, name); err != nil {
		return nil, fmt.Errorf("delete kube cluster %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- helpers ----

func rolesSliceToSystemRoles(roles []string) []types.SystemRole {
	out := make([]types.SystemRole, len(roles))
	for i, r := range roles {
		out[i] = types.SystemRole(r)
	}
	return out
}
