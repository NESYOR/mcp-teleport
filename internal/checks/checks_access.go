package checks

import (
	"strings"

	"mcp-teleport-analyzer/internal/models"
)

const (
	stepUserExists     = "USER_EXISTS"
	stepResourceFound  = "RESOURCE_FOUND"
	stepResourceHealthy = "RESOURCE_HEALTHY"
	stepLockCheck      = "LOCK_CHECK"
	stepRoleAssigned   = "ROLE_ASSIGNED"
	stepLabelMatch     = "LABEL_MATCH"
	stepMFARequired    = "MFA_REQUIRED"
	stepAccessRequests = "ACCESS_REQUESTS"

	resultPass = "pass"
	resultFail = "fail"
	resultWarn = "warn"
	resultSkip = "skip"
)

// DiagnoseUserResourceAccess runs a step-by-step access diagnosis for a given
// user and resource, returning the full AccessDiagnosis result.
func DiagnoseUserResourceAccess(
	username, resourceName, resourceType string,
	users []models.UserInfo,
	roles []models.RoleInfo,
	resourceLabels map[string]string,
	resourceFound, resourceHealthy bool,
	locks []models.Lock,
	requests []models.AccessRequest,
) *models.AccessDiagnosis {
	diag := &models.AccessDiagnosis{
		Username:     username,
		ResourceName: resourceName,
		ResourceType: resourceType,
	}

	// Build quick lookups.
	roleByName := map[string]models.RoleInfo{}
	for _, r := range roles {
		roleByName[r.Name] = r
	}

	// Step 1: USER_EXISTS
	var foundUser *models.UserInfo
	for i := range users {
		if users[i].Name == username {
			foundUser = &users[i]
			break
		}
	}
	if foundUser == nil {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepUserExists,
			Result: resultFail,
			Detail: "User " + username + " not found in cluster",
		})
		diag.AccessGranted = false
		return diag
	}
	diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
		Step:   stepUserExists,
		Result: resultPass,
		Detail: "User found with roles: " + strings.Join(foundUser.Roles, ", "),
	})

	// Step 2: RESOURCE_FOUND
	if !resourceFound {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepResourceFound,
			Result: resultFail,
			Detail: resourceType + " " + resourceName + " is not registered in the cluster",
		})
		diag.AccessGranted = false
		return diag
	}
	diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
		Step:   stepResourceFound,
		Result: resultPass,
		Detail: resourceType + " " + resourceName + " is registered",
	})

	// Step 3: RESOURCE_HEALTHY
	if !resourceHealthy {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepResourceHealthy,
			Result: resultWarn,
			Detail: resourceType + " " + resourceName + " has a stale heartbeat or is unhealthy",
		})
	} else {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepResourceHealthy,
			Result: resultPass,
		})
	}

	// Step 4: LOCK_CHECK
	activeLocks := findActiveLocks(username, foundUser.Roles, resourceName, locks)
	diag.ActiveLocks = activeLocks
	if len(activeLocks) > 0 {
		targets := make([]string, 0, len(activeLocks))
		for _, l := range activeLocks {
			targets = append(targets, l.Name+"("+l.Target+")")
		}
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepLockCheck,
			Result: resultFail,
			Detail: "Active locks apply: " + strings.Join(targets, "; "),
		})
		diag.AccessGranted = false
		return diag
	}
	diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
		Step:   stepLockCheck,
		Result: resultPass,
		Detail: "No active locks targeting this user or resource",
	})

	// Step 5: ROLE_ASSIGNED
	if len(foundUser.Roles) == 0 {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepRoleAssigned,
			Result: resultFail,
			Detail: "User has no roles assigned",
		})
		diag.AccessGranted = false
		return diag
	}
	diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
		Step:   stepRoleAssigned,
		Result: resultPass,
		Detail: "User has " + strings.Join(foundUser.Roles, ", "),
	})

	// Step 6: LABEL_MATCH
	matchingRoles := []string{}
	for _, roleName := range foundUser.Roles {
		role, ok := roleByName[roleName]
		if !ok {
			continue
		}
		if labelsMatch(role.Allow.NodeLabels, resourceLabels) {
			matchingRoles = append(matchingRoles, roleName)
		}
	}
	if len(matchingRoles) == 0 {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepLabelMatch,
			Result: resultFail,
			Detail: "None of the user's roles match the resource labels",
		})
		diag.AccessGranted = false
		return diag
	}
	diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
		Step:   stepLabelMatch,
		Result: resultPass,
		Detail: "Roles with matching labels: " + strings.Join(matchingRoles, ", "),
	})

	// Step 7: MFA_REQUIRED
	mfaRequired := false
	for _, roleName := range matchingRoles {
		role := roleByName[roleName]
		if role.Options.RequireMFAType != "" {
			mfaRequired = true
			break
		}
	}
	if mfaRequired {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepMFARequired,
			Result: resultWarn,
			Detail: "Per-session MFA is required by one or more matching roles",
		})
	} else {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepMFARequired,
			Result: resultPass,
			Detail: "No per-session MFA requirement",
		})
	}

	// Step 8: ACCESS_REQUESTS
	pendingReqs := []models.AccessRequest{}
	for _, req := range requests {
		if req.User == username && req.State == "PENDING" {
			pendingReqs = append(pendingReqs, req)
		}
	}
	diag.PendingRequests = pendingReqs
	if len(pendingReqs) > 0 {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepAccessRequests,
			Result: resultWarn,
			Detail: strings.Join(reqSummaries(pendingReqs), "; "),
		})
	} else {
		diag.Steps = append(diag.Steps, models.AccessDiagnosisStep{
			Step:   stepAccessRequests,
			Result: resultPass,
			Detail: "No pending access requests",
		})
	}

	diag.AccessGranted = true
	return diag
}

// findActiveLocks returns locks that target the user, any of their roles, or the resource.
func findActiveLocks(username string, userRoles []string, resourceName string, locks []models.Lock) []models.Lock {
	var active []models.Lock
	for _, lock := range locks {
		target := lock.Target
		// Check if lock targets user.
		if strings.Contains(target, "user:"+username) {
			active = append(active, lock)
			continue
		}
		// Check if lock targets any of the user's roles.
		for _, role := range userRoles {
			if strings.Contains(target, "role:"+role) {
				active = append(active, lock)
				break
			}
		}
		// Check if lock targets the node/resource.
		if resourceName != "" && strings.Contains(target, "node:"+resourceName) {
			active = append(active, lock)
		}
	}
	return active
}

// labelsMatch checks if the role's node labels selector matches the resource labels.
// A nil or empty selector matches everything. Wildcard "*" matches any value.
func labelsMatch(selector map[string][]string, resourceLabels map[string]string) bool {
	if len(selector) == 0 {
		return true
	}
	for key, values := range selector {
		if key == "*" {
			return true
		}
		resourceVal, exists := resourceLabels[key]
		if !exists {
			return false
		}
		matched := false
		for _, v := range values {
			if v == "*" || v == resourceVal {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func reqSummaries(reqs []models.AccessRequest) []string {
	out := make([]string, 0, len(reqs))
	for _, r := range reqs {
		out = append(out, "id="+r.ID+" roles="+strings.Join(r.Roles, ","))
	}
	return out
}
