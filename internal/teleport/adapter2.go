package teleport

import (
	"context"
	"fmt"

	devicepb "github.com/gravitational/teleport/api/gen/proto/go/teleport/devicetrust/v1"
	loginrulepb "github.com/gravitational/teleport/api/gen/proto/go/teleport/loginrule/v1"
	workloadidentityv1pb "github.com/gravitational/teleport/api/gen/proto/go/teleport/workloadidentity/v1"
)

// ---- Integrations ----

func (a *Adapter) GetIntegrations(ctx context.Context) ([]byte, error) {
	var all []any
	nextToken := ""
	for {
		integrations, next, err := a.client.ListIntegrations(ctx, 500, nextToken)
		if err != nil {
			if len(all) == 0 {
				return nil, fmt.Errorf("list integrations: %w", err)
			}
			break
		}
		for _, item := range integrations {
			all = append(all, item)
		}
		if next == "" {
			break
		}
		nextToken = next
	}
	return marshalJSON(all)
}

func (a *Adapter) GetIntegration(ctx context.Context, name string) ([]byte, error) {
	ig, err := a.client.GetIntegration(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get integration %s: %w", name, err)
	}
	return marshalJSON(ig)
}

func (a *Adapter) DeleteIntegration(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteIntegration(ctx, name); err != nil {
		return nil, fmt.Errorf("delete integration %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- User Groups ----

func (a *Adapter) GetUserGroups(ctx context.Context) ([]byte, error) {
	var all []any
	nextToken := ""
	for {
		groups, next, err := a.client.ListUserGroups(ctx, 500, nextToken)
		if err != nil {
			if len(all) == 0 {
				return nil, fmt.Errorf("list user groups: %w", err)
			}
			break
		}
		for _, g := range groups {
			all = append(all, g)
		}
		if next == "" {
			break
		}
		nextToken = next
	}
	return marshalJSON(all)
}

func (a *Adapter) GetUserGroup(ctx context.Context, name string) ([]byte, error) {
	g, err := a.client.GetUserGroup(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get user group %s: %w", name, err)
	}
	return marshalJSON(g)
}

func (a *Adapter) DeleteUserGroup(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteUserGroup(ctx, name); err != nil {
		return nil, fmt.Errorf("delete user group %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Remote Clusters ----

func (a *Adapter) GetRemoteClusters(ctx context.Context) ([]byte, error) {
	clusters, err := a.client.GetRemoteClusters(ctx)
	if err != nil {
		return nil, fmt.Errorf("get remote clusters: %w", err)
	}
	return marshalJSON(clusters)
}

func (a *Adapter) GetRemoteCluster(ctx context.Context, name string) ([]byte, error) {
	cluster, err := a.client.GetRemoteCluster(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get remote cluster %s: %w", name, err)
	}
	return marshalJSON(cluster)
}

func (a *Adapter) DeleteRemoteCluster(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteRemoteCluster(ctx, name); err != nil {
		return nil, fmt.Errorf("delete remote cluster %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Network Restrictions ----

func (a *Adapter) GetNetworkRestrictions(ctx context.Context) ([]byte, error) {
	restrictions, err := a.client.GetNetworkRestrictions(ctx)
	if err != nil {
		return nil, fmt.Errorf("get network restrictions: %w", err)
	}
	return marshalJSON(restrictions)
}

// ---- Connection Diagnostic ----

func (a *Adapter) GetConnectionDiagnostic(ctx context.Context, name string) ([]byte, error) {
	diag, err := a.client.GetConnectionDiagnostic(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get connection diagnostic %s: %w", name, err)
	}
	return marshalJSON(diag)
}

// ---- SAML IdP Service Providers ----

func (a *Adapter) GetSAMLIdPServiceProviders(ctx context.Context) ([]byte, error) {
	var all []any
	nextToken := ""
	for {
		providers, next, err := a.client.ListSAMLIdPServiceProviders(ctx, 500, nextToken)
		if err != nil {
			if len(all) == 0 {
				return nil, fmt.Errorf("list saml idp service providers: %w", err)
			}
			break
		}
		for _, p := range providers {
			all = append(all, p)
		}
		if next == "" {
			break
		}
		nextToken = next
	}
	return marshalJSON(all)
}

func (a *Adapter) GetSAMLIdPServiceProvider(ctx context.Context, name string) ([]byte, error) {
	p, err := a.client.GetSAMLIdPServiceProvider(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get saml idp service provider %s: %w", name, err)
	}
	return marshalJSON(p)
}

func (a *Adapter) DeleteSAMLIdPServiceProvider(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteSAMLIdPServiceProvider(ctx, name); err != nil {
		return nil, fmt.Errorf("delete saml idp service provider %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Login Rules ----

func (a *Adapter) GetLoginRules(ctx context.Context) ([]byte, error) {
	var all []any
	nextToken := ""
	lrc := a.client.LoginRuleClient()
	for {
		resp, err := lrc.ListLoginRules(ctx, &loginrulepb.ListLoginRulesRequest{
			PageSize:  500,
			PageToken: nextToken,
		})
		if err != nil {
			if len(all) == 0 {
				return nil, fmt.Errorf("list login rules: %w", err)
			}
			break
		}
		for _, r := range resp.LoginRules {
			all = append(all, r)
		}
		if resp.NextPageToken == "" {
			break
		}
		nextToken = resp.NextPageToken
	}
	return marshalJSON(all)
}

func (a *Adapter) GetLoginRule(ctx context.Context, name string) ([]byte, error) {
	rule, err := a.client.GetLoginRule(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("get login rule %s: %w", name, err)
	}
	return marshalJSON(rule)
}

func (a *Adapter) DeleteLoginRule(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteLoginRule(ctx, name); err != nil {
		return nil, fmt.Errorf("delete login rule %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Workload Identity ----

func (a *Adapter) GetWorkloadIdentities(ctx context.Context) ([]byte, error) {
	var all []any
	nextToken := ""
	wic := a.client.WorkloadIdentityResourceServiceClient()
	for {
		resp, err := wic.ListWorkloadIdentities(ctx, &workloadidentityv1pb.ListWorkloadIdentitiesRequest{
			PageSize:  500,
			PageToken: nextToken,
		})
		if err != nil {
			if len(all) == 0 {
				return nil, fmt.Errorf("list workload identities: %w", err)
			}
			break
		}
		for _, wi := range resp.WorkloadIdentities {
			all = append(all, wi)
		}
		if resp.NextPageToken == "" {
			break
		}
		nextToken = resp.NextPageToken
	}
	return marshalJSON(all)
}

func (a *Adapter) DeleteWorkloadIdentity(ctx context.Context, name string) ([]byte, error) {
	if err := a.client.DeleteWorkloadIdentity(ctx, name); err != nil {
		return nil, fmt.Errorf("delete workload identity %s: %w", name, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": name})
}

// ---- Device Trust ----

func (a *Adapter) GetDevices(ctx context.Context) ([]byte, error) {
	var all []any
	dtc := a.client.DevicesClient()
	nextToken := ""
	for {
		resp, err := dtc.ListDevices(ctx, &devicepb.ListDevicesRequest{
			PageSize:  500,
			PageToken: nextToken,
		})
		if err != nil {
			if len(all) == 0 {
				return nil, fmt.Errorf("list devices: %w", err)
			}
			break
		}
		for _, d := range resp.Devices {
			all = append(all, d)
		}
		if resp.NextPageToken == "" {
			break
		}
		nextToken = resp.NextPageToken
	}
	return marshalJSON(all)
}

func (a *Adapter) GetDevice(ctx context.Context, id string) ([]byte, error) {
	d, err := a.client.DevicesClient().GetDevice(ctx, &devicepb.GetDeviceRequest{DeviceId: id})
	if err != nil {
		return nil, fmt.Errorf("get device %s: %w", id, err)
	}
	return marshalJSON(d)
}

func (a *Adapter) DeleteDevice(ctx context.Context, id string) ([]byte, error) {
	if _, err := a.client.DevicesClient().DeleteDevice(ctx, &devicepb.DeleteDeviceRequest{DeviceId: id}); err != nil {
		return nil, fmt.Errorf("delete device %s: %w", id, err)
	}
	return marshalJSON(map[string]any{"ok": true, "deleted": id})
}
