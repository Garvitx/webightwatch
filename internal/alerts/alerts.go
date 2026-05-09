// Package alerts dispatches notifications to configured channels.
package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/webightwatch/webightwatch/internal/db"
	"github.com/webightwatch/webightwatch/internal/models"
	"github.com/wneessen/go-mail"
)

const (
	EventDown      = "down"
	EventRecovery  = "recovery"
	EventSSLExpiry = "ssl_expiry"
	EventSlow      = "slow"
	EventContent   = "content_mismatch"
	EventDNSChange = "dns_change"
)

type Settings struct {
	SMTPHost    string
	SMTPPort    int
	SMTPUser    string
	SMTPPass    string
	SMTPFrom    string
	SMTPTLSMode string // "tls", "starttls", "none"
	EmailTo     string

	TextBeeBaseURL string
	TextBeeDevice  string
	TextBeeAPIKey  string
	SMSTo          string

	DemoMode bool
}

func LoadSettings(ctx context.Context, d *db.DB, demoMode bool) (*Settings, error) {
	m, err := d.GetSettings(ctx, "alert.")
	if err != nil {
		return nil, err
	}
	port := 587
	if v := m["smtp_port"]; v != "" {
		fmt.Sscanf(v, "%d", &port)
	}
	return &Settings{
		SMTPHost:       m["smtp_host"],
		SMTPPort:       port,
		SMTPUser:       m["smtp_user"],
		SMTPPass:       m["smtp_pass"],
		SMTPFrom:       m["smtp_from"],
		SMTPTLSMode:    firstNonEmpty(m["smtp_tls"], "starttls"),
		EmailTo:        m["email_to"],
		TextBeeBaseURL: firstNonEmpty(m["textbee_base_url"], "https://api.textbee.dev"),
		TextBeeDevice:  m["textbee_device"],
		TextBeeAPIKey:  m["textbee_api_key"],
		SMSTo:          m["sms_to"],
		DemoMode:       demoMode,
	}, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Store is the subset of *db.DB the dispatcher needs. Extracted as an
// interface so the dedup logic can be tested without a real database.
type Store interface {
	GetAlertState(ctx context.Context, targetID uuid.UUID, eventType string) (*time.Time, string, error)
	SetAlertState(ctx context.Context, targetID uuid.UUID, eventType string, sentAt time.Time, value string) error
	RecordAlertEvent(ctx context.Context, e *models.AlertEvent) error
}

type Dispatcher struct {
	DB       Store
	Log      *slog.Logger
	Settings func() *Settings

	queue chan job
	wg    sync.WaitGroup
}

type job struct {
	target  *models.Target
	event   string
	subject string
	body    string
	value   string
}

func NewDispatcher(d Store, log *slog.Logger, settingsFn func() *Settings) *Dispatcher {
	return &Dispatcher{
		DB:       d,
		Log:      log,
		Settings: settingsFn,
		queue:    make(chan job, 256),
	}
}

func (d *Dispatcher) Start(ctx context.Context, workers int) {
	if workers <= 0 {
		workers = 2
	}
	for i := 0; i < workers; i++ {
		d.wg.Add(1)
		go d.worker(ctx)
	}
}

func (d *Dispatcher) Stop() {
	close(d.queue)
	d.wg.Wait()
}

// Enqueue performs cooldown/dedup logic and queues the alert if it should fire.
// Returns true if queued.
func (d *Dispatcher) Enqueue(ctx context.Context, target *models.Target, event, subject, body, value string) bool {
	cooldown := time.Duration(target.Alerts.CooldownMinutes) * time.Minute
	if cooldown <= 0 {
		cooldown = 30 * time.Minute
	}
	lastSent, lastValue, err := d.DB.GetAlertState(ctx, target.ID, event)
	if err != nil {
		d.Log.Error("alert state read", "err", err)
	}
	now := time.Now()
	if lastSent != nil && now.Sub(*lastSent) < cooldown && lastValue == value {
		return false
	}
	if err := d.DB.SetAlertState(ctx, target.ID, event, now, value); err != nil {
		d.Log.Error("alert state write", "err", err)
	}
	select {
	case d.queue <- job{target: target, event: event, subject: subject, body: body, value: value}:
		return true
	default:
		d.Log.Warn("alert queue full, dropping", "event", event, "target", target.Name)
		return false
	}
}

func (d *Dispatcher) worker(ctx context.Context) {
	defer d.wg.Done()
	for j := range d.queue {
		d.dispatch(ctx, j)
	}
}

func (d *Dispatcher) dispatch(ctx context.Context, j job) {
	settings := d.Settings()
	smsWanted, emailWanted := channelsFor(j.target.Alerts, j.event)

	if smsWanted {
		d.sendSMS(ctx, settings, j)
	}
	if emailWanted {
		d.sendEmail(ctx, settings, j)
	}
	if !smsWanted && !emailWanted {
		// Still record a "skipped" so operators see something was suppressed
		_ = d.DB.RecordAlertEvent(ctx, &models.AlertEvent{
			TargetID:   j.target.ID,
			TargetName: j.target.Name,
			EventType:  j.event,
			Channel:    "none",
			Subject:    j.subject,
			Body:       j.body,
			Success:    true,
			Error:      "no channels enabled",
		})
	}
}

func channelsFor(a models.AlertConfig, event string) (sms, email bool) {
	switch event {
	case EventDown:
		return a.DownSMS, a.DownEmail
	case EventRecovery:
		return a.RecoverySMS, a.RecoveryEmail
	case EventSSLExpiry:
		return a.SSLExpirySMS, a.SSLExpiryEmail
	case EventSlow:
		return a.SlowSMS, a.SlowEmail
	case EventContent:
		return a.ContentSMS, a.ContentEmail
	case EventDNSChange:
		return a.DNSChangeSMS, a.DNSChangeEmail
	}
	return false, false
}

func (d *Dispatcher) sendSMS(ctx context.Context, s *Settings, j job) {
	to := s.SMSTo
	body := truncate(j.subject+" — "+j.body, 280)
	ev := &models.AlertEvent{
		TargetID:   j.target.ID,
		TargetName: j.target.Name,
		EventType:  j.event,
		Channel:    "sms",
		Recipient:  to,
		Subject:    j.subject,
		Body:       body,
	}
	if s.DemoMode {
		ev.Success = true
		ev.Error = "DEMO_MODE: SMS suppressed"
		_ = d.DB.RecordAlertEvent(ctx, ev)
		d.Log.Info("demo mode: SMS suppressed", "target", j.target.Name, "event", j.event)
		return
	}
	if s.TextBeeAPIKey == "" || s.TextBeeDevice == "" || to == "" {
		ev.Success = false
		ev.Error = "TextBee not configured"
		_ = d.DB.RecordAlertEvent(ctx, ev)
		return
	}
	err := d.retry(ctx, 3, func(attempt int) error {
		return sendTextBee(ctx, s, to, body)
	})
	if err != nil {
		ev.Error = err.Error()
		ev.Success = false
	} else {
		ev.Success = true
	}
	_ = d.DB.RecordAlertEvent(ctx, ev)
}

func (d *Dispatcher) sendEmail(ctx context.Context, s *Settings, j job) {
	to := s.EmailTo
	ev := &models.AlertEvent{
		TargetID:   j.target.ID,
		TargetName: j.target.Name,
		EventType:  j.event,
		Channel:    "email",
		Recipient:  to,
		Subject:    j.subject,
		Body:       j.body,
	}
	if s.DemoMode {
		ev.Success = true
		ev.Error = "DEMO_MODE: email suppressed"
		_ = d.DB.RecordAlertEvent(ctx, ev)
		d.Log.Info("demo mode: email suppressed", "target", j.target.Name, "event", j.event)
		return
	}
	if s.SMTPHost == "" || s.SMTPFrom == "" || to == "" {
		ev.Error = "SMTP not configured"
		_ = d.DB.RecordAlertEvent(ctx, ev)
		return
	}
	err := d.retry(ctx, 3, func(attempt int) error {
		return sendSMTP(ctx, s, to, j.subject, j.body)
	})
	if err != nil {
		ev.Error = err.Error()
	} else {
		ev.Success = true
	}
	_ = d.DB.RecordAlertEvent(ctx, ev)
}

func (d *Dispatcher) retry(ctx context.Context, attempts int, fn func(int) error) error {
	var lastErr error
	delay := 500 * time.Millisecond
	for i := 0; i < attempts; i++ {
		if err := fn(i); err != nil {
			lastErr = err
			d.Log.Warn("alert dispatch attempt failed", "attempt", i+1, "err", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
			delay *= 2
			continue
		}
		return nil
	}
	return lastErr
}

func sendTextBee(ctx context.Context, s *Settings, to, body string) error {
	base := strings.TrimRight(s.TextBeeBaseURL, "/")
	url := fmt.Sprintf("%s/api/v1/gateway/devices/%s/send-sms", base, s.TextBeeDevice)
	payload := map[string]any{
		"recipients": []string{to},
		"message":    body,
	}
	buf, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", s.TextBeeAPIKey)
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("textbee returned %d", resp.StatusCode)
}

func sendSMTP(ctx context.Context, s *Settings, to, subject, body string) error {
	if s.SMTPHost == "" {
		return errors.New("smtp host not set")
	}
	m := mail.NewMsg()
	if err := m.From(s.SMTPFrom); err != nil {
		return err
	}
	if err := m.To(to); err != nil {
		return err
	}
	m.Subject(subject)
	m.SetBodyString(mail.TypeTextPlain, body)
	opts := []mail.Option{
		mail.WithPort(s.SMTPPort),
		mail.WithTimeout(15 * time.Second),
	}
	if s.SMTPUser != "" {
		opts = append(opts,
			mail.WithSMTPAuth(mail.SMTPAuthLogin),
			mail.WithUsername(s.SMTPUser),
			mail.WithPassword(s.SMTPPass),
		)
	}
	switch strings.ToLower(s.SMTPTLSMode) {
	case "tls", "ssl":
		opts = append(opts, mail.WithSSLPort(false))
	case "none":
		opts = append(opts, mail.WithTLSPolicy(mail.NoTLS))
	default:
		opts = append(opts, mail.WithTLSPolicy(mail.TLSMandatory))
	}
	c, err := mail.NewClient(s.SMTPHost, opts...)
	if err != nil {
		return err
	}
	return c.DialAndSendWithContext(ctx, m)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
