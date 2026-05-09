package models

import (
	"time"

	"github.com/google/uuid"
)

type Role string

const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

type User struct {
	ID           uuid.UUID
	Username     string
	PasswordHash string
	Role         Role
	CreatedAt    time.Time
}

type CheckType string

const (
	CheckHTTP    CheckType = "http"
	CheckSSL     CheckType = "ssl"
	CheckDNS     CheckType = "dns"
	CheckContent CheckType = "content"
	CheckLatency CheckType = "latency"
)

func AllCheckTypes() []CheckType {
	return []CheckType{CheckHTTP, CheckSSL, CheckDNS, CheckContent, CheckLatency}
}

type CheckStatus string

const (
	StatusPass  CheckStatus = "pass"
	StatusFail  CheckStatus = "fail"
	StatusError CheckStatus = "error"
)

type Target struct {
	ID            uuid.UUID
	Name          string
	URL           string
	Notes         string
	IntervalSec   int
	Paused        bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
	ChecksEnabled map[CheckType]bool
	Config        TargetConfig
	Alerts        AlertConfig
}

type TargetConfig struct {
	HTTP    HTTPConfig    `json:"http"`
	SSL     SSLConfig     `json:"ssl"`
	DNS     DNSConfig     `json:"dns"`
	Content ContentConfig `json:"content"`
	Latency LatencyConfig `json:"latency"`
}

type HTTPConfig struct {
	Method          string `json:"method"`
	ExpectedStatus  []int  `json:"expected_status"`
	TimeoutSec      int    `json:"timeout_sec"`
	FollowRedirects bool   `json:"follow_redirects"`
}

type SSLConfig struct {
	WarnDays []int `json:"warn_days"`
}

type DNSConfig struct {
	ExpectedIPs []string `json:"expected_ips"`
}

type ContentConfig struct {
	MustContain string `json:"must_contain"`
	IsRegex     bool   `json:"is_regex"`
}

type LatencyConfig struct {
	ThresholdMs      int `json:"threshold_ms"`
	ConsecutiveFails int `json:"consecutive_fails"`
}

type AlertConfig struct {
	DownSMS         bool `json:"down_sms"`
	DownEmail       bool `json:"down_email"`
	RecoverySMS     bool `json:"recovery_sms"`
	RecoveryEmail   bool `json:"recovery_email"`
	SSLExpirySMS    bool `json:"ssl_expiry_sms"`
	SSLExpiryEmail  bool `json:"ssl_expiry_email"`
	SlowSMS         bool `json:"slow_sms"`
	SlowEmail       bool `json:"slow_email"`
	ContentSMS      bool `json:"content_sms"`
	ContentEmail    bool `json:"content_email"`
	DNSChangeSMS    bool `json:"dns_change_sms"`
	DNSChangeEmail  bool `json:"dns_change_email"`
	CooldownMinutes int  `json:"cooldown_minutes"`
}

func DefaultTargetConfig() TargetConfig {
	return TargetConfig{
		HTTP: HTTPConfig{
			Method:          "GET",
			ExpectedStatus:  []int{200},
			TimeoutSec:      15,
			FollowRedirects: true,
		},
		SSL:     SSLConfig{WarnDays: []int{30, 14, 7}},
		DNS:     DNSConfig{},
		Content: ContentConfig{},
		Latency: LatencyConfig{ThresholdMs: 2000, ConsecutiveFails: 3},
	}
}

func DefaultAlertConfig() AlertConfig {
	return AlertConfig{
		DownEmail:       true,
		RecoveryEmail:   true,
		SSLExpiryEmail:  true,
		SlowEmail:       true,
		ContentEmail:    true,
		DNSChangeEmail:  true,
		CooldownMinutes: 30,
	}
}

type CheckResult struct {
	ID         uuid.UUID
	TargetID   uuid.UUID
	CheckType  CheckType
	Status     CheckStatus
	LatencyMs  int
	StatusCode int
	Detail     string
	Extra      map[string]any
	RanAt      time.Time
}

type Incident struct {
	ID            uuid.UUID
	TargetID      uuid.UUID
	TargetName    string
	StartedAt     time.Time
	EndedAt       *time.Time
	AffectedTypes []CheckType
	LastDetail    string
}

type AlertEvent struct {
	ID         uuid.UUID
	TargetID   uuid.UUID
	TargetName string
	EventType  string
	Channel    string
	Recipient  string
	Subject    string
	Body       string
	Success    bool
	Error      string
	CreatedAt  time.Time
}

type Setting struct {
	Key       string
	Value     string
	UpdatedAt time.Time
}

type TargetStatus struct {
	Target       *Target
	OverallUp    bool
	Paused       bool
	LastResults  map[CheckType]*CheckResult
	LastChecked  *time.Time
	OpenIncident *Incident
}
