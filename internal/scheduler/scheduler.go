// Package scheduler runs check executions on each target's interval, records
// results, manages incidents, and forwards events to the alert dispatcher.
package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/webightwatch/webightwatch/internal/alerts"
	"github.com/webightwatch/webightwatch/internal/checks"
	"github.com/webightwatch/webightwatch/internal/db"
	"github.com/webightwatch/webightwatch/internal/metrics"
	"github.com/webightwatch/webightwatch/internal/models"
)

type Scheduler struct {
	DB         *db.DB
	Log        *slog.Logger
	Runner     *checks.Runner
	Dispatcher *alerts.Dispatcher
	Metrics    *metrics.Metrics

	mu      sync.Mutex
	cancels map[uuid.UUID]context.CancelFunc

	wg sync.WaitGroup

	checksRun atomic.Int64
}

func New(d *db.DB, log *slog.Logger, runner *checks.Runner, dispatcher *alerts.Dispatcher, m *metrics.Metrics) *Scheduler {
	return &Scheduler{
		DB:         d,
		Log:        log,
		Runner:     runner,
		Dispatcher: dispatcher,
		Metrics:    m,
		cancels:    map[uuid.UUID]context.CancelFunc{},
	}
}

// Start launches loops for all currently-enabled targets and a refresher that
// adds/removes loops as targets are created or paused.
func (s *Scheduler) Start(ctx context.Context) error {
	if err := s.refresh(ctx); err != nil {
		return err
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := s.refresh(ctx); err != nil {
					s.Log.Error("scheduler refresh", "err", err)
				}
			}
		}
	}()
	return nil
}

// Stop blocks until all running loops have exited cleanly.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	for _, c := range s.cancels {
		c()
	}
	s.cancels = map[uuid.UUID]context.CancelFunc{}
	s.mu.Unlock()
	s.wg.Wait()
}

// refresh syncs the running loops with the targets table.
func (s *Scheduler) refresh(ctx context.Context) error {
	targets, err := s.DB.ListTargets(ctx)
	if err != nil {
		return err
	}
	want := map[uuid.UUID]*models.Target{}
	for _, t := range targets {
		if !t.Paused {
			want[t.ID] = t
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// stop loops for removed/paused
	for id, cancel := range s.cancels {
		if _, ok := want[id]; !ok {
			cancel()
			delete(s.cancels, id)
		}
	}
	// start loops for new
	for id, t := range want {
		if _, running := s.cancels[id]; running {
			continue
		}
		loopCtx, cancel := context.WithCancel(ctx)
		s.cancels[id] = cancel
		s.wg.Add(1)
		go s.targetLoop(loopCtx, t.ID)
	}
	return nil
}

func (s *Scheduler) targetLoop(ctx context.Context, targetID uuid.UUID) {
	defer s.wg.Done()

	// Initial jitter so all loops don't fire on the same tick
	jitter := time.Duration(rand.Int64N(int64(15 * time.Second)))
	select {
	case <-ctx.Done():
		return
	case <-time.After(jitter):
	}

	for {
		t, err := s.DB.GetTarget(ctx, targetID)
		if err != nil {
			s.Log.Error("scheduler get target", "id", targetID, "err", err)
			return
		}
		if t.Paused {
			return
		}
		s.RunOnce(ctx, t)
		interval := time.Duration(t.IntervalSec) * time.Second
		if interval < 30*time.Second {
			interval = 30 * time.Second
		}
		// small +/- jitter
		j := time.Duration(rand.Int64N(int64(2 * time.Second)))
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval + j):
		}
	}
}

// RunOnce runs all enabled checks for a target sequentially (each with its own
// timeout), records results, evaluates incidents, and dispatches alerts.
func (s *Scheduler) RunOnce(ctx context.Context, t *models.Target) {
	results := map[models.CheckType]*models.CheckResult{}
	for _, ct := range models.AllCheckTypes() {
		if !t.ChecksEnabled[ct] {
			continue
		}
		runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		res := s.Runner.Run(runCtx, t, ct)
		cancel()
		results[ct] = res
		if err := s.DB.RecordCheckResult(ctx, res); err != nil {
			s.Log.Error("record check result", "target", t.Name, "type", ct, "err", err)
		}
		if s.Metrics != nil {
			s.Metrics.IncCheck(string(ct), string(res.Status))
		}
		s.checksRun.Add(1)
	}

	failingTypes := []models.CheckType{}
	var lastFailDetail string
	for ct, r := range results {
		if r.Status == models.StatusFail || r.Status == models.StatusError {
			failingTypes = append(failingTypes, ct)
			lastFailDetail = string(ct) + ": " + r.Detail
		}
	}
	sort.Slice(failingTypes, func(i, j int) bool {
		return string(failingTypes[i]) < string(failingTypes[j])
	})

	s.handleIncident(ctx, t, failingTypes, lastFailDetail)
	s.handleAlerts(ctx, t, results, failingTypes)
}

func (s *Scheduler) handleIncident(ctx context.Context, t *models.Target, failing []models.CheckType, detail string) {
	open, err := s.DB.GetOpenIncident(ctx, t.ID)
	if err != nil && err != db.ErrNotFound {
		s.Log.Error("incident lookup", "target", t.Name, "err", err)
		return
	}
	if len(failing) > 0 {
		if open == nil {
			inc := &models.Incident{
				TargetID:      t.ID,
				StartedAt:     time.Now().UTC(),
				AffectedTypes: failing,
				LastDetail:    detail,
			}
			if err := s.DB.OpenIncident(ctx, inc); err != nil {
				s.Log.Error("open incident", "target", t.Name, "err", err)
				return
			}
			s.Log.Warn("incident opened", "target", t.Name, "types", failing)
		} else {
			if err := s.DB.UpdateIncidentTypes(ctx, open.ID, failing, detail); err != nil {
				s.Log.Error("update incident", "err", err)
			}
		}
	} else if open != nil {
		if err := s.DB.CloseIncident(ctx, open.ID, time.Now().UTC()); err != nil {
			s.Log.Error("close incident", "err", err)
			return
		}
		s.Log.Info("incident closed", "target", t.Name)
	}
}

func (s *Scheduler) handleAlerts(ctx context.Context, t *models.Target, results map[models.CheckType]*models.CheckResult, failing []models.CheckType) {
	// Down alert: any check failing
	if len(failing) > 0 {
		summary := summarizeFailing(failing)
		body := fmt.Sprintf("Target %q (%s) is failing: %s", t.Name, t.URL, summary)
		s.Dispatcher.Enqueue(ctx, t, alerts.EventDown,
			fmt.Sprintf("[WebightWatch] %s is DOWN", t.Name), body, summary)
	}

	// Recovery: was failing previously, now healthy. We track this via alert_state on EventDown.
	if len(failing) == 0 {
		lastSent, lastValue, _ := s.DB.GetAlertState(ctx, t.ID, alerts.EventDown)
		if lastSent != nil && lastValue != "" {
			body := fmt.Sprintf("Target %q (%s) has recovered", t.Name, t.URL)
			if s.Dispatcher.Enqueue(ctx, t, alerts.EventRecovery,
				fmt.Sprintf("[WebightWatch] %s has RECOVERED", t.Name), body, "recovered") {
				_ = s.DB.SetAlertState(ctx, t.ID, alerts.EventDown, time.Now(), "")
			}
		}
	}

	// SSL expiry warning
	if r, ok := results[models.CheckSSL]; ok && r.Status == models.StatusPass {
		if days, ok := intFromExtra(r.Extra, "days_left"); ok {
			thresholds := t.Config.SSL.WarnDays
			if len(thresholds) == 0 {
				thresholds = []int{30, 14, 7}
			}
			sort.Sort(sort.Reverse(sort.IntSlice(thresholds)))
			for _, th := range thresholds {
				if days <= th {
					body := fmt.Sprintf("SSL certificate for %s expires in %d days", t.URL, days)
					s.Dispatcher.Enqueue(ctx, t, alerts.EventSSLExpiry,
						fmt.Sprintf("[WebightWatch] SSL expiring soon: %s", t.Name), body, fmt.Sprintf("threshold-%d", th))
					break
				}
			}
		}
	}

	// Slow latency: only fire after N consecutive fails
	if r, ok := results[models.CheckLatency]; ok && r.Status == models.StatusFail {
		need := t.Config.Latency.ConsecutiveFails
		if need <= 0 {
			need = 3
		}
		got, _ := s.DB.RecentConsecutiveLatencyFails(ctx, t.ID, need)
		if got >= need {
			body := fmt.Sprintf("Target %q has had %d consecutive slow responses (latest %dms)", t.Name, got, r.LatencyMs)
			s.Dispatcher.Enqueue(ctx, t, alerts.EventSlow,
				fmt.Sprintf("[WebightWatch] %s is slow", t.Name), body, fmt.Sprintf("%dms", r.LatencyMs))
		}
	}

	// Content mismatch
	if r, ok := results[models.CheckContent]; ok && r.Status == models.StatusFail {
		body := fmt.Sprintf("Content assertion failed for %s: %s", t.URL, r.Detail)
		s.Dispatcher.Enqueue(ctx, t, alerts.EventContent,
			fmt.Sprintf("[WebightWatch] %s content mismatch", t.Name), body, "content")
	}

	// DNS change
	if r, ok := results[models.CheckDNS]; ok {
		if ips, ok := r.Extra["ips"]; ok {
			b, _ := json.Marshal(ips)
			value := string(b)
			lastSent, lastValue, _ := s.DB.GetAlertState(ctx, t.ID, alerts.EventDNSChange)
			if lastValue != "" && lastValue != value {
				body := fmt.Sprintf("DNS for %s changed: was %s, now %s", t.URL, lastValue, value)
				s.Dispatcher.Enqueue(ctx, t, alerts.EventDNSChange,
					fmt.Sprintf("[WebightWatch] %s DNS changed", t.Name), body, value)
			} else if lastSent == nil {
				_ = s.DB.SetAlertState(ctx, t.ID, alerts.EventDNSChange, time.Now(), value)
			}
		}
	}
}

func summarizeFailing(types []models.CheckType) string {
	parts := make([]string, len(types))
	for i, t := range types {
		parts[i] = string(t)
	}
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}

func intFromExtra(m map[string]any, key string) (int, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		if err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func (s *Scheduler) ChecksRun() int64 { return s.checksRun.Load() }
