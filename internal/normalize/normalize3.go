package normalize

import (
	"encoding/json"

	"mcp-teleport-analyzer/internal/models"
)

// ---- Access Lists ----

type accessListSpec struct {
	Title         string   `json:"title"`
	Members       []accessListMember `json:"members"`
	OwnershipMode string   `json:"ownership"`
}

type accessListMember struct {
	Name string `json:"name"`
}

// AccessLists parses a JSON list of Teleport access list resources.
func AccessLists(raw []byte) (*models.AccessListsSummary, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	summary := &models.AccessListsSummary{}
	for _, res := range resources {
		var spec accessListSpec
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &spec)
		}

		members := make([]string, 0, len(spec.Members))
		for _, m := range spec.Members {
			members = append(members, m.Name)
		}

		summary.Lists = append(summary.Lists, models.AccessListInfo{
			Name:          res.Metadata.Name,
			Title:         spec.Title,
			Members:       members,
			OwnershipMode: spec.OwnershipMode,
		})
	}
	summary.Total = len(summary.Lists)
	return summary, nil
}

// ---- Bot Instances ----

type botInstanceSpec struct {
	BotName           string `json:"bot_name"`
	AuthServerVersion string `json:"auth_server_version"`
	Hostname          string `json:"hostname"`
}

// BotInstances parses a JSON list of Teleport bot instance resources.
func BotInstances(raw []byte) (*models.BotInstancesSummary, error) {
	// Bot instances may come as a list of objects with instance_id.
	var items []struct {
		InstanceID string          `json:"instance_id"`
		BotName    string          `json:"bot_name"`
		Spec       json.RawMessage `json:"spec"`
		Metadata   resourceMeta    `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		// Try as teleportResource list.
		resources, err2 := unmarshalResources(raw)
		if err2 != nil {
			return nil, err2
		}
		summary := &models.BotInstancesSummary{}
		for _, res := range resources {
			var spec botInstanceSpec
			if res.Spec != nil {
				_ = json.Unmarshal(res.Spec, &spec)
			}
			summary.Instances = append(summary.Instances, models.BotInstance{
				BotName:           spec.BotName,
				InstanceID:        res.Metadata.Name,
				AuthServerVersion: spec.AuthServerVersion,
				Hostname:          spec.Hostname,
			})
		}
		summary.Total = len(summary.Instances)
		return summary, nil
	}

	summary := &models.BotInstancesSummary{}
	for _, item := range items {
		var spec botInstanceSpec
		if item.Spec != nil {
			_ = json.Unmarshal(item.Spec, &spec)
		}
		botName := item.BotName
		if botName == "" {
			botName = spec.BotName
		}
		summary.Instances = append(summary.Instances, models.BotInstance{
			BotName:           botName,
			InstanceID:        item.InstanceID,
			AuthServerVersion: spec.AuthServerVersion,
			Hostname:          spec.Hostname,
		})
	}
	summary.Total = len(summary.Instances)
	return summary, nil
}

// ---- Alerts ----

type alertSpec struct {
	Message  string            `json:"message"`
	Severity int               `json:"severity"`
	Labels   map[string]string `json:"labels"`
	Created  string            `json:"created"`
	Expires  string            `json:"expires"`
}

// Alerts parses a JSON list of Teleport cluster alert resources.
func Alerts(raw []byte) (*models.AlertsSummary, error) {
	resources, err := unmarshalResources(raw)
	if err != nil {
		return nil, err
	}

	summary := &models.AlertsSummary{}
	for _, res := range resources {
		var spec alertSpec
		if res.Spec != nil {
			_ = json.Unmarshal(res.Spec, &spec)
		}

		severityStr := alertSeverity(spec.Severity)
		summary.Alerts = append(summary.Alerts, models.ClusterAlert{
			Name:     res.Metadata.Name,
			Message:  spec.Message,
			Severity: severityStr,
			Labels:   spec.Labels,
			Created:  spec.Created,
			Expires:  spec.Expires,
		})
	}
	summary.Total = len(summary.Alerts)
	return summary, nil
}

func alertSeverity(level int) string {
	switch level {
	case 0:
		return "info"
	case 1:
		return "medium"
	case 2:
		return "high"
	case 3:
		return "critical"
	default:
		return "info"
	}
}

// ---- Recordings ----

type recordingEvent struct {
	SessionID  string   `json:"sid"`
	Start      string   `json:"session_start"`
	End        string   `json:"session_end"`
	Duration   string   `json:"duration"`
	User       string   `json:"user"`
	Login      string   `json:"login"`
	ServerID   string   `json:"server_id"`
	ServerAddr string   `json:"server_addr"`
	Kind       string   `json:"session_kind"`
}

// Recordings parses a JSON list of session end/recording events.
func Recordings(raw []byte) (*models.RecordingsSummary, error) {
	var events []recordingEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		// Try as wrapped list.
		var wrapped struct {
			Items []recordingEvent `json:"events"`
		}
		if err2 := json.Unmarshal(raw, &wrapped); err2 != nil {
			return nil, err
		}
		events = wrapped.Items
	}

	summary := &models.RecordingsSummary{}
	for _, ev := range events {
		nodes := []string{}
		if ev.ServerID != "" {
			nodes = append(nodes, ev.ServerID)
		}
		duration := ev.Duration
		if duration == "" && ev.Start != "" && ev.End != "" {
			t1, err1 := parseTime(ev.Start)
			t2, err2 := parseTime(ev.End)
			if err1 == nil && err2 == nil {
				duration = t2.Sub(t1).String()
			}
		}
		summary.Recordings = append(summary.Recordings, models.Recording{
			SessionID: ev.SessionID,
			Start:     ev.Start,
			End:       ev.End,
			Duration:  duration,
			User:      ev.User,
			Login:     ev.Login,
			Nodes:     nodes,
			Kind:      ev.Kind,
		})
	}
	summary.Total = len(summary.Recordings)
	return summary, nil
}
