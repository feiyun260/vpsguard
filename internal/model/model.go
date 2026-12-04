package model

import "time"

type LogLevel string

const (
	LogSecurity LogLevel = "security"
	LogNormal   LogLevel = "normal"
)

type Severity string

const (
	P0 Severity = "P0"
	P1 Severity = "P1"
	P2 Severity = "P2"
)

type Event struct {
	ID       string    `json:"id,omitempty"`
	At       time.Time `json:"at"`
	Rule     string    `json:"rule"`
	Severity Severity  `json:"severity"`
	TargetIP string    `json:"target_ip,omitempty"`
	Message  string    `json:"message"`
	NodeID   string    `json:"node_id,omitempty"`
	Ban      *Ban      `json:"ban,omitempty"`
}

type Ban struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	Rule      string    `json:"rule"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Backend   string    `json:"backend"`
	DryRun    bool      `json:"dry_run"`
}

type Heartbeat struct {
	NodeID string `json:"node_id"`
	Alias  string `json:"alias"`
	Group  string `json:"group,omitempty"`
	Bans   []Ban  `json:"bans"`
}

type EventBatch struct {
	NodeID string  `json:"node_id"`
	Events []Event `json:"events"`
}
