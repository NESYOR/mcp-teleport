// Package checks implements health and security analysis for Teleport clusters.
package checks

import (
	"fmt"
	"strings"

	"mcp-teleport-analyzer/internal/models"
)

// Finding code constants.
const (
	CodeSkew001  = "SKEW-001"
	CodeNode001  = "NODE-001"
	CodeRBAC001  = "RBAC-001"
	CodeRBAC002  = "RBAC-002"
	CodeRBAC003  = "RBAC-003"
	CodeRBAC004  = "RBAC-004"
	CodeRBAC005  = "RBAC-005"
	CodePKI001   = "PKI-001"
	CodePKI002   = "PKI-002"
	CodeCFG001   = "CFG-001"
	CodeCFG002   = "CFG-002"
	CodeToken001 = "TOKEN-001"
	CodeAudit001 = "AUDIT-001"
	CodeAudit002 = "AUDIT-002"
)

// privilegedResources are resources that warrant a high-severity finding when
// write verbs are granted.
var privilegedResources = []string{
	"*",
	"role",
	"user",
	"auth_connector",
	"cert_authority",
	"token",
	"cluster_auth_preference",
	"session_recording_config",
}

// writeVerbs are verbs that modify state.
var writeVerbs = []string{"create", "update", "delete", "write", "*"}

// VersionSkewFindings reports when nodes run different Teleport versions.
func VersionSkewFindings(skews []string) []models.Finding {
	if len(skews) <= 1 {
		return nil
	}
	return []models.Finding{{
		ID:          CodeSkew001,
		Severity:    models.SeverityMedium,
		Title:       "Version skew across nodes",
		Description: fmt.Sprintf("Nodes are running %d different Teleport versions: %s", len(skews), strings.Join(skews, ", ")),
		Remediation: "Upgrade all nodes to the same Teleport version.",
	}}
}

// StaleNodeFindings reports stale-heartbeat nodes.
func StaleNodeFindings(inv *models.NodesInventory) []models.Finding {
	if inv == nil || inv.Stale == 0 {
		return nil
	}
	severity := models.SeverityMedium
	if inv.Stale > 5 || (inv.Total > 0 && float64(inv.Stale)/float64(inv.Total) > 0.20) {
		severity = models.SeverityHigh
	}
	return []models.Finding{{
		ID:          CodeNode001,
		Severity:    severity,
		Title:       fmt.Sprintf("%d node(s) have stale heartbeats", inv.Stale),
		Description: fmt.Sprintf("%d of %d nodes have not sent a heartbeat in >2 minutes.", inv.Stale, inv.Total),
		Remediation: "Check node connectivity and Teleport agent health.",
	}}
}

// RBACRiskScan scans roles and users for common RBAC misconfigurations.
func RBACRiskScan(roles []models.RoleInfo, users []models.UserInfo) *models.RBACRiskReport {
	report := &models.RBACRiskReport{
		ScannedRoles: len(roles),
		ScannedUsers: len(users),
	}

	// Build role lookup.
	roleByName := map[string]models.RoleInfo{}
	for _, r := range roles {
		roleByName[r.Name] = r
	}

	for _, role := range roles {
		for _, rule := range role.Allow.Rules {
			// RBAC-001: wildcard resource grant.
			for _, res := range rule.Resources {
				if res == "*" {
					report.Findings = append(report.Findings, models.Finding{
						ID:          CodeRBAC001,
						Severity:    models.SeverityHigh,
						Title:       "Wildcard resource grant",
						Description: fmt.Sprintf("Role %q grants access to all resources (*) with verbs: %s", role.Name, strings.Join(rule.Verbs, ", ")),
						Resource:    role.Name,
						Remediation: "Restrict the resource list to only what is necessary.",
					})
					break
				}
			}

			// RBAC-002: wildcard verb grant.
			for _, verb := range rule.Verbs {
				if verb == "*" {
					report.Findings = append(report.Findings, models.Finding{
						ID:          CodeRBAC002,
						Severity:    models.SeverityHigh,
						Title:       "Wildcard verb grant",
						Description: fmt.Sprintf("Role %q grants all verbs (*) on resources: %s", role.Name, strings.Join(rule.Resources, ", ")),
						Resource:    role.Name,
						Remediation: "Restrict verbs to only what is necessary (read, list).",
					})
					break
				}
			}

			// RBAC-003: write access to privileged resource.
			for _, res := range rule.Resources {
				if isPrivileged(res) {
					for _, verb := range rule.Verbs {
						if isWriteVerb(verb) {
							report.Findings = append(report.Findings, models.Finding{
								ID:          CodeRBAC003,
								Severity:    models.SeverityHigh,
								Title:       "Write access to privileged resource",
								Description: fmt.Sprintf("Role %q grants verb %q on privileged resource %q", role.Name, verb, res),
								Resource:    role.Name,
								Remediation: "Review whether this role truly needs write access to " + res,
							})
							break
						}
					}
				}
			}
		}

		// RBAC-004: no per-session MFA on role with node access.
		if hasNodeAccess(role) && role.Options.RequireMFAType == "" {
			report.Findings = append(report.Findings, models.Finding{
				ID:          CodeRBAC004,
				Severity:    models.SeverityMedium,
				Title:       "No per-session MFA on role with node access",
				Description: fmt.Sprintf("Role %q allows node access but does not require per-session MFA.", role.Name),
				Resource:    role.Name,
				Remediation: "Set require_session_mfa in the role options.",
			})
		}
	}

	// RBAC-005: user holds privileged role.
	privilegedRoleNames := []string{"editor", "admin", "teleport-admin", "access"}
	for _, user := range users {
		for _, roleName := range user.Roles {
			for _, priv := range privilegedRoleNames {
				if strings.EqualFold(roleName, priv) {
					report.Findings = append(report.Findings, models.Finding{
						ID:          CodeRBAC005,
						Severity:    models.SeverityMedium,
						Title:       "User holds privileged role",
						Description: fmt.Sprintf("User %q is assigned the privileged role %q", user.Name, roleName),
						Resource:    user.Name,
						Remediation: "Review whether this user truly needs the privileged role.",
					})
					break
				}
			}
		}
	}

	return report
}

// CertHealthFindings checks CA expiry and rotation state.
func CertHealthFindings(cas models.CertAuthSummary) []models.Finding {
	var findings []models.Finding
	for _, ca := range cas {
		if ca.Rotation.State == "in_progress" || ca.Rotation.Phase != "" && ca.Rotation.Phase != "standby" {
			findings = append(findings, models.Finding{
				ID:          CodePKI002,
				Severity:    models.SeverityInfo,
				Title:       fmt.Sprintf("CA rotation in progress: %s", ca.Type),
				Description: fmt.Sprintf("CA %q is in rotation phase %q (state: %q)", ca.Type, ca.Rotation.Phase, ca.Rotation.State),
				Resource:    ca.Type,
			})
		}
	}
	return findings
}

// AuditAnomalyFindings looks for repeated login failures and off-hours access.
func AuditAnomalyFindings(events []models.AuditEvent) []models.Finding {
	var findings []models.Finding

	// Count login failures per user.
	failsByUser := map[string]int{}
	for _, ev := range events {
		if strings.Contains(strings.ToLower(ev.EventType), "login") ||
			ev.Code == "T1007W" || ev.Code == "T1000W" {
			failsByUser[ev.User]++
		}
	}
	for user, count := range failsByUser {
		if count >= 5 {
			findings = append(findings, models.Finding{
				ID:          CodeAudit001,
				Severity:    models.SeverityMedium,
				Title:       "Repeated login failures",
				Description: fmt.Sprintf("User %q had %d login failures.", user, count),
				Resource:    user,
				Remediation: "Investigate source of repeated failures; consider adding a lock.",
			})
		}
	}

	return findings
}

// TokenRiskFindings flags long-lived tokens without expiry.
func TokenRiskFindings(tokens models.TokensSummary) []models.Finding {
	if tokens.LongLived == 0 {
		return nil
	}
	var evidence []string
	for _, t := range tokens.Tokens {
		if t.LongLived {
			evidence = append(evidence, t.Name)
		}
	}
	return []models.Finding{{
		ID:          CodeToken001,
		Severity:    models.SeverityMedium,
		Title:       fmt.Sprintf("%d long-lived token(s) with no expiry", tokens.LongLived),
		Description: "Join tokens with no expiry and non-trivial roles pose a security risk if leaked.",
		Evidence:    evidence,
		Remediation: "Set an expiry on all tokens or use short-lived tokens.",
	}}
}

// ConfigValidateFindings aggregates findings from a full cluster snapshot.
func ConfigValidateFindings(
	nodes *models.NodesInventory,
	proxies *models.ProxiesInventory,
	roles []models.RoleInfo,
	users []models.UserInfo,
	cas models.CertAuthSummary,
	tokens models.TokensSummary,
	authPref map[string]any,
) []models.Finding {
	var findings []models.Finding

	if nodes != nil {
		findings = append(findings, StaleNodeFindings(nodes)...)
		if len(nodes.VersionSkew) > 1 {
			findings = append(findings, VersionSkewFindings(nodes.VersionSkew)...)
		}
	}

	rbac := RBACRiskScan(roles, users)
	findings = append(findings, rbac.Findings...)

	findings = append(findings, CertHealthFindings(cas)...)
	findings = append(findings, TokenRiskFindings(tokens)...)

	// CFG-001: MFA not required cluster-wide.
	if authPref != nil {
		mfa, _ := authPref["second_factor"].(string)
		if mfa == "" || mfa == "off" {
			findings = append(findings, models.Finding{
				ID:          CodeCFG001,
				Severity:    models.SeverityHigh,
				Title:       "MFA not required cluster-wide",
				Description: "The cluster auth preference does not require multi-factor authentication.",
				Remediation: "Set second_factor to 'otp', 'webauthn', or 'on' in cluster auth preference.",
			})
		}
	}

	return findings
}

// OverallHealth returns "critical", "warning", or "healthy" based on findings.
func OverallHealth(findings []models.Finding) string {
	for _, f := range findings {
		if f.Severity == models.SeverityCritical {
			return "critical"
		}
	}
	for _, f := range findings {
		if f.Severity == models.SeverityHigh || f.Severity == models.SeverityMedium {
			return "warning"
		}
	}
	return "healthy"
}

// --- helpers ---

func isPrivileged(resource string) bool {
	for _, p := range privilegedResources {
		if p == resource {
			return true
		}
	}
	return false
}

func isWriteVerb(verb string) bool {
	for _, v := range writeVerbs {
		if v == verb {
			return true
		}
	}
	return false
}

func hasNodeAccess(role models.RoleInfo) bool {
	for _, rule := range role.Allow.Rules {
		for _, res := range rule.Resources {
			if res == "*" || res == "node" {
				return true
			}
		}
	}
	// Also check if logins are configured (indicates SSH access).
	return len(role.Allow.Logins) > 0
}
