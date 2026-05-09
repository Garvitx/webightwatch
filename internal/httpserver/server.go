// Package httpserver wires routes, middleware, templates, and static assets.
package httpserver

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/webightwatch/webightwatch/internal/alerts"
	"github.com/webightwatch/webightwatch/internal/auth"
	"github.com/webightwatch/webightwatch/internal/checks"
	"github.com/webightwatch/webightwatch/internal/db"
	"github.com/webightwatch/webightwatch/internal/metrics"
	"github.com/webightwatch/webightwatch/internal/models"
	"github.com/webightwatch/webightwatch/internal/scheduler"
)

//go:embed templates/*.html web/*
var assetsFS embed.FS

type Server struct {
	DB         *db.DB
	Log        *slog.Logger
	Auth       *auth.Manager
	Runner     *checks.Runner
	Scheduler  *scheduler.Scheduler
	Dispatcher *alerts.Dispatcher
	Metrics    *metrics.Metrics
	DemoMode   bool
	// One *template.Template per page, each containing _layout.html and that
	// page's overrides. Required because Go's html/template treats `{{define}}`
	// as global within a tree, so a single combined tree would let the last
	// page's content/title block clobber every other page.
	Templates map[string]*template.Template
}

func New(database *db.DB, log *slog.Logger, am *auth.Manager, runner *checks.Runner, sch *scheduler.Scheduler, disp *alerts.Dispatcher, m *metrics.Metrics, demo bool) (*Server, error) {
	s := &Server{
		DB:         database,
		Log:        log,
		Auth:       am,
		Runner:     runner,
		Scheduler:  sch,
		Dispatcher: disp,
		Metrics:    m,
		DemoMode:   demo,
	}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) loadTemplates() error {
	funcs := template.FuncMap{
		"upper": strings.ToUpper,
		"lower": strings.ToLower,
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.Local().Format("2006-01-02 15:04:05")
		},
		"fmtTimePtr": func(t *time.Time) string {
			if t == nil || t.IsZero() {
				return "ongoing"
			}
			return t.Local().Format("2006-01-02 15:04:05")
		},
		"since": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			d := time.Since(t)
			return shortDuration(d) + " ago"
		},
		"duration": func(start time.Time, end *time.Time) string {
			endT := time.Now()
			if end != nil {
				endT = *end
			}
			return shortDuration(endT.Sub(start))
		},
		"isAdmin": func(u *models.User) bool {
			return u != nil && u.Role == models.RoleAdmin
		},
		"hasCheck": func(t *models.Target, ct string) bool {
			return t.ChecksEnabled[models.CheckType(ct)]
		},
		"join": func(sep string, items []models.CheckType) string {
			parts := make([]string, len(items))
			for i, x := range items {
				parts[i] = string(x)
			}
			return strings.Join(parts, sep)
		},
		"jsonPretty": func(v any) string {
			b, _ := json.MarshalIndent(v, "", "  ")
			return string(b)
		},
		"statusBadge": func(status string) template.HTML {
			class := "status-unknown"
			switch status {
			case "up":
				class = "status-up"
			case "down":
				class = "status-down"
			case "paused":
				class = "status-paused"
			case "warn":
				class = "status-warn"
			}
			return template.HTML(fmt.Sprintf(`<span class="status-pill %s">%s</span>`, class, strings.ToUpper(status)))
		},
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
		"max": func(a, b int) int {
			if a > b {
				return a
			}
			return b
		},
		"latencyChartData": latencyChartData,
		"checkTypeLabel":   checkTypeLabel,
		"truncStr": func(s string, n int) string {
			if len(s) <= n {
				return s
			}
			return s[:n-1] + "…"
		},
		"daysLeft": func(extra map[string]any) string {
			if v, ok := extra["days_left"]; ok {
				return fmt.Sprintf("%v", v)
			}
			return ""
		},
	}
	tplFS, err := fs.Sub(assetsFS, "templates")
	if err != nil {
		return err
	}
	layoutBytes, err := fs.ReadFile(tplFS, "_layout.html")
	if err != nil {
		return fmt.Errorf("read layout: %w", err)
	}
	pages, err := fs.Glob(tplFS, "*.html")
	if err != nil {
		return err
	}
	s.Templates = map[string]*template.Template{}
	for _, p := range pages {
		if p == "_layout.html" {
			continue
		}
		t := template.New("layout").Funcs(funcs)
		if _, err := t.Parse(string(layoutBytes)); err != nil {
			return fmt.Errorf("parse layout: %w", err)
		}
		body, err := fs.ReadFile(tplFS, p)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		if _, err := t.Parse(string(body)); err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}
		s.Templates[p] = t
	}
	return nil
}

func shortDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd %dh", int(d.Hours()/24), int(d.Hours())%24)
}

func checkTypeLabel(ct string) string {
	switch ct {
	case "http":
		return "HTTP Status"
	case "ssl":
		return "SSL Certificate"
	case "dns":
		return "DNS Resolution"
	case "content":
		return "Content"
	case "latency":
		return "Latency"
	}
	return ct
}

func latencyChartData(results []*models.CheckResult) template.JS {
	type pt struct {
		T int64 `json:"t"`
		L int   `json:"l"`
	}
	pts := make([]pt, 0, len(results))
	for _, r := range results {
		if r.LatencyMs > 0 {
			pts = append(pts, pt{T: r.RanAt.Unix(), L: r.LatencyMs})
		}
	}
	b, _ := json.Marshal(pts)
	return template.JS(b)
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(s.requestLogger)

	// Static
	staticFS, _ := fs.Sub(assetsFS, "web")
	r.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))

	// Public
	r.Get("/health", s.handleHealth)
	r.Get("/metrics", s.handleMetrics)
	r.Get("/login", s.handleLoginGET)
	r.Post("/login", s.handleLoginPOST)
	r.Post("/logout", s.handleLogout)

	// Authenticated
	r.Group(func(r chi.Router) {
		r.Use(s.requireUser)
		r.Get("/", s.handleOverview)
		r.Get("/targets/{id}", s.handleTargetDetail)
		r.Get("/incidents", s.handleIncidents)
	})

	// Admin
	r.Group(func(r chi.Router) {
		r.Use(s.requireAdmin)
		r.Get("/targets/new", s.handleTargetNew)
		r.Post("/targets", s.handleTargetCreate)
		r.Get("/targets/{id}/edit", s.handleTargetEdit)
		r.Post("/targets/{id}", s.handleTargetUpdate)
		r.Post("/targets/{id}/delete", s.handleTargetDelete)
		r.Post("/targets/{id}/pause", s.handleTargetPause)
		r.Post("/targets/{id}/check-now", s.handleCheckNow)
		r.Get("/settings", s.handleSettings)
		r.Post("/settings", s.handleSettingsUpdate)
		r.Get("/users", s.handleUsers)
		r.Post("/users", s.handleUserCreate)
		r.Post("/users/{id}/password", s.handleUserPassword)
		r.Post("/users/{id}/role", s.handleUserRole)
		r.Post("/users/{id}/delete", s.handleUserDelete)
	})

	return r
}

// Middleware

type ctxKey string

const userKey ctxKey = "user"

func (s *Server) requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		s.Log.Debug("http", "method", r.Method, "path", r.URL.Path, "status", ww.Status(), "dur_ms", time.Since(start).Milliseconds())
	})
}

func (s *Server) requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := s.Auth.CurrentUser(r.Context(), r)
		if err != nil || u == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), userKey, u)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := s.Auth.CurrentUser(r.Context(), r)
		if err != nil || u == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if u.Role != models.RoleAdmin {
			http.Error(w, "forbidden — admin only", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), userKey, u)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func userFrom(r *http.Request) *models.User {
	v := r.Context().Value(userKey)
	if v == nil {
		return nil
	}
	return v.(*models.User)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["DemoMode"] = s.DemoMode
	data["Year"] = time.Now().Year()
	if u := userFrom(r); u != nil {
		data["User"] = u
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	t, ok := s.Templates[name]
	if !ok {
		s.Log.Error("template not found", "name", name)
		http.Error(w, "template not found: "+name, http.StatusInternalServerError)
		return
	}
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		s.Log.Error("template render", "name", name, "err", err)
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

// Handlers

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.DB.Pool.Ping(ctx); err != nil {
		http.Error(w, "db down", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	json.NewEncoder(w).Encode(map[string]any{"status": "ok", "checks_run": s.Scheduler.ChecksRun()})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	s.Metrics.Handler().ServeHTTP(w, r)
}

// Login

func (s *Server) handleLoginGET(w http.ResponseWriter, r *http.Request) {
	if u, _ := s.Auth.CurrentUser(r.Context(), r); u != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, "login.html", map[string]any{
		"Error":  r.URL.Query().Get("err"),
		"Notice": r.URL.Query().Get("notice"),
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) handleLoginPOST(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	ip := clientIP(r)

	byIP, byUser, _ := s.DB.RecentFailedLoginCount(r.Context(), ip, username, 10*time.Minute)
	if byIP > 20 || byUser > 8 {
		s.Log.Warn("login rate limited", "ip", ip, "user", username)
		http.Redirect(w, r, "/login?err=Too+many+attempts.+Try+again+later.", http.StatusSeeOther)
		return
	}

	u, err := s.DB.GetUserByUsername(r.Context(), username)
	if err != nil {
		_ = s.DB.RecordLoginAttempt(r.Context(), ip, username, false)
		http.Redirect(w, r, "/login?err=Invalid+credentials", http.StatusSeeOther)
		return
	}
	ok, err := auth.VerifyPassword(password, u.PasswordHash)
	if err != nil || !ok {
		_ = s.DB.RecordLoginAttempt(r.Context(), ip, username, false)
		http.Redirect(w, r, "/login?err=Invalid+credentials", http.StatusSeeOther)
		return
	}
	_ = s.DB.RecordLoginAttempt(r.Context(), ip, username, true)
	if err := s.Auth.Login(r.Context(), w, u.ID); err != nil {
		http.Error(w, "login error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.Auth.Logout(r.Context(), w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// Overview

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	targets, err := s.DB.ListTargets(r.Context())
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	statusFilter := r.URL.Query().Get("status")
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	type row struct {
		Target         *models.Target
		LastChecked    time.Time
		HasLastChecked bool
		LatencyMs      int
		Status         string
		LastDetail     string
		OpenIncident   *models.Incident
		SSLDaysLeft    int
		HasSSLDaysLeft bool
		SSLWarn        bool
	}
	rows := []row{}
	upCount, downCount, pausedCount := 0, 0, 0
	for _, t := range targets {
		results, _ := s.DB.LastResults(r.Context(), t.ID)
		open, _ := s.DB.GetOpenIncident(r.Context(), t.ID)
		var lastChecked time.Time
		hasLastChecked := false
		var latency int
		var detail string
		failing := false
		warn := false
		sslDays := 0
		hasSSLDays := false
		for ct, res := range results {
			ts := res.RanAt
			if !hasLastChecked || ts.After(lastChecked) {
				lastChecked = ts
				hasLastChecked = true
			}
			if ct == models.CheckHTTP || ct == models.CheckLatency {
				if res.LatencyMs > latency {
					latency = res.LatencyMs
				}
			}
			if res.Status != models.StatusPass {
				failing = true
				detail = string(ct) + ": " + res.Detail
			}
			if ct == models.CheckSSL {
				if v, ok := res.Extra["days_left"]; ok {
					sslDays = int(toFloat(v))
					hasSSLDays = true
					if sslDays <= 14 && sslDays >= 0 {
						warn = true
					}
				}
			}
		}
		var status string
		switch {
		case t.Paused:
			status = "paused"
			pausedCount++
		case failing:
			status = "down"
			downCount++
		case warn:
			status = "warn"
			upCount++
		default:
			status = "up"
			upCount++
		}
		if statusFilter != "" && statusFilter != status {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(t.Name), q) && !strings.Contains(strings.ToLower(t.URL), q) {
			continue
		}
		rows = append(rows, row{
			Target: t, LastChecked: lastChecked, HasLastChecked: hasLastChecked,
			LatencyMs: latency, Status: status, LastDetail: detail,
			OpenIncident: open, SSLDaysLeft: sslDays, HasSSLDaysLeft: hasSSLDays,
			SSLWarn: hasSSLDays && sslDays <= 14 && sslDays >= 0,
		})
	}

	openIncidents, _ := s.DB.ListIncidents(r.Context(), true, 25)
	s.render(w, r, "overview.html", map[string]any{
		"Rows":          rows,
		"UpCount":       upCount,
		"DownCount":     downCount,
		"PausedCount":   pausedCount,
		"OpenIncidents": openIncidents,
		"StatusFilter":  statusFilter,
		"Query":         r.URL.Query().Get("q"),
	})
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	}
	return 0
}

// Target detail

func (s *Server) handleTargetDetail(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	t, err := s.DB.GetTarget(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	results, _ := s.DB.ListResultsForTarget(r.Context(), id, 50)
	last, _ := s.DB.LastResults(r.Context(), id)
	openInc, _ := s.DB.GetOpenIncident(r.Context(), id)
	pastInc, _ := s.DB.ListIncidentsForTarget(r.Context(), id, 25)

	rangeStr := r.URL.Query().Get("range")
	var since time.Time
	switch rangeStr {
	case "7d":
		since = time.Now().Add(-7 * 24 * time.Hour)
	case "30d":
		since = time.Now().Add(-30 * 24 * time.Hour)
	default:
		rangeStr = "24h"
		since = time.Now().Add(-24 * time.Hour)
	}
	latencyResults, _ := s.DB.ListLatencyResults(r.Context(), id, since)

	s.render(w, r, "target.html", map[string]any{
		"Target":         t,
		"Results":        results,
		"LastResults":    last,
		"OpenIncident":   openInc,
		"PastIncidents":  pastInc,
		"Range":          rangeStr,
		"LatencyResults": latencyResults,
		"LatencyData":    latencyChartData(latencyResults),
	})
}

// Incidents page

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	open, _ := s.DB.ListIncidents(r.Context(), true, 100)
	all, _ := s.DB.ListIncidents(r.Context(), false, 200)
	past := []*models.Incident{}
	for _, i := range all {
		if i.EndedAt != nil {
			past = append(past, i)
		}
	}
	s.render(w, r, "incidents.html", map[string]any{
		"Open": open,
		"Past": past,
	})
}

// Targets CRUD (admin)

func (s *Server) handleTargetNew(w http.ResponseWriter, r *http.Request) {
	t := &models.Target{
		IntervalSec:   60,
		Config:        models.DefaultTargetConfig(),
		Alerts:        models.DefaultAlertConfig(),
		ChecksEnabled: map[models.CheckType]bool{models.CheckHTTP: true},
	}
	s.render(w, r, "target_form.html", map[string]any{
		"Target":   t,
		"IsNew":    true,
		"PostPath": "/targets",
	})
}

func (s *Server) handleTargetEdit(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	t, err := s.DB.GetTarget(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.render(w, r, "target_form.html", map[string]any{
		"Target":   t,
		"IsNew":    false,
		"PostPath": "/targets/" + id.String(),
	})
}

func (s *Server) parseTargetForm(r *http.Request, t *models.Target) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	t.Name = strings.TrimSpace(r.PostFormValue("name"))
	t.URL = strings.TrimSpace(r.PostFormValue("url"))
	t.Notes = r.PostFormValue("notes")
	if t.Name == "" || t.URL == "" {
		return errors.New("name and url are required")
	}
	if _, err := url.Parse(t.URL); err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if v := r.PostFormValue("interval_sec"); v != "" {
		n, _ := strconv.Atoi(v)
		if n < 30 {
			n = 30
		}
		t.IntervalSec = n
	}
	t.Paused = r.PostFormValue("paused") == "on"

	t.ChecksEnabled = map[models.CheckType]bool{}
	for _, ct := range models.AllCheckTypes() {
		if r.PostFormValue("enable_"+string(ct)) == "on" {
			t.ChecksEnabled[ct] = true
		}
	}

	cfg := models.DefaultTargetConfig()
	if v := r.PostFormValue("http_method"); v != "" {
		cfg.HTTP.Method = strings.ToUpper(v)
	}
	if v := r.PostFormValue("http_expected_status"); v != "" {
		codes := []int{}
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if n, err := strconv.Atoi(p); err == nil {
				codes = append(codes, n)
			}
		}
		if len(codes) > 0 {
			cfg.HTTP.ExpectedStatus = codes
		}
	}
	if v := r.PostFormValue("http_timeout_sec"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.HTTP.TimeoutSec = n
		}
	}
	cfg.HTTP.FollowRedirects = r.PostFormValue("http_follow_redirects") == "on"

	if v := r.PostFormValue("ssl_warn_days"); v != "" {
		days := []int{}
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if n, err := strconv.Atoi(p); err == nil {
				days = append(days, n)
			}
		}
		if len(days) > 0 {
			cfg.SSL.WarnDays = days
		}
	}
	if v := r.PostFormValue("dns_expected_ips"); v != "" {
		ips := []string{}
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				ips = append(ips, p)
			}
		}
		cfg.DNS.ExpectedIPs = ips
	}
	cfg.Content.MustContain = r.PostFormValue("content_must_contain")
	cfg.Content.IsRegex = r.PostFormValue("content_is_regex") == "on"
	if v := r.PostFormValue("latency_threshold_ms"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Latency.ThresholdMs = n
		}
	}
	if v := r.PostFormValue("latency_consecutive_fails"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Latency.ConsecutiveFails = n
		}
	}
	t.Config = cfg

	a := models.AlertConfig{
		DownSMS:         r.PostFormValue("alert_down_sms") == "on",
		DownEmail:       r.PostFormValue("alert_down_email") == "on",
		RecoverySMS:     r.PostFormValue("alert_recovery_sms") == "on",
		RecoveryEmail:   r.PostFormValue("alert_recovery_email") == "on",
		SSLExpirySMS:    r.PostFormValue("alert_ssl_sms") == "on",
		SSLExpiryEmail:  r.PostFormValue("alert_ssl_email") == "on",
		SlowSMS:         r.PostFormValue("alert_slow_sms") == "on",
		SlowEmail:       r.PostFormValue("alert_slow_email") == "on",
		ContentSMS:      r.PostFormValue("alert_content_sms") == "on",
		ContentEmail:    r.PostFormValue("alert_content_email") == "on",
		DNSChangeSMS:    r.PostFormValue("alert_dns_sms") == "on",
		DNSChangeEmail:  r.PostFormValue("alert_dns_email") == "on",
		CooldownMinutes: 30,
	}
	if v := r.PostFormValue("alert_cooldown_minutes"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			a.CooldownMinutes = n
		}
	}
	t.Alerts = a
	return nil
}

func (s *Server) handleTargetCreate(w http.ResponseWriter, r *http.Request) {
	t := &models.Target{}
	if err := s.parseTargetForm(r, t); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.DB.CreateTarget(r.Context(), t); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/targets/"+t.ID.String(), http.StatusSeeOther)
}

func (s *Server) handleTargetUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	t, err := s.DB.GetTarget(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.parseTargetForm(r, t); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.DB.UpdateTarget(r.Context(), t); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/targets/"+t.ID.String(), http.StatusSeeOther)
}

func (s *Server) handleTargetDelete(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.DB.DeleteTarget(r.Context(), id); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleTargetPause(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	t, err := s.DB.GetTarget(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	t.Paused = !t.Paused
	if err := s.DB.UpdateTarget(r.Context(), t); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/targets/"+id.String(), http.StatusSeeOther)
}

func (s *Server) handleCheckNow(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	t, err := s.DB.GetTarget(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		s.Scheduler.RunOnce(ctx, t)
	}()
	http.Redirect(w, r, "/targets/"+id.String(), http.StatusSeeOther)
}

// Settings

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	settingsMap, _ := s.DB.GetSettings(r.Context(), "alert.")
	retention, _ := s.DB.GetSetting(r.Context(), "retention.days")
	if retention == "" {
		retention = "30"
	}
	s.render(w, r, "settings.html", map[string]any{
		"Settings":  settingsMap,
		"Retention": retention,
		"Notice":    r.URL.Query().Get("notice"),
	})
}

func (s *Server) handleSettingsUpdate(w http.ResponseWriter, r *http.Request) {
	if s.DemoMode {
		http.Redirect(w, r, "/settings?notice=settings+are+read-only+in+demo+mode", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	keys := []string{
		"smtp_host", "smtp_port", "smtp_user", "smtp_pass", "smtp_from", "smtp_tls", "email_to",
		"textbee_base_url", "textbee_device", "textbee_api_key", "sms_to",
	}
	for _, k := range keys {
		v := r.PostFormValue(k)
		// don't overwrite secret with empty value if "_keep" set
		if (k == "smtp_pass" || k == "textbee_api_key") && v == "" && r.PostFormValue(k+"_keep") == "1" {
			continue
		}
		if err := s.DB.SetSetting(r.Context(), "alert."+k, v); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
	}
	if v := r.PostFormValue("retention_days"); v != "" {
		_ = s.DB.SetSetting(r.Context(), "retention.days", v)
	}
	http.Redirect(w, r, "/settings?notice=Saved", http.StatusSeeOther)
}

// Users

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.DB.ListUsers(r.Context())
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.render(w, r, "users.html", map[string]any{
		"Users":  users,
		"Notice": r.URL.Query().Get("notice"),
		"Error":  r.URL.Query().Get("err"),
	})
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	role := models.Role(r.PostFormValue("role"))
	if username == "" || password == "" || (role != models.RoleAdmin && role != models.RoleViewer) {
		http.Redirect(w, r, "/users?err=invalid+input", http.StatusSeeOther)
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	u := &models.User{Username: username, PasswordHash: hash, Role: role}
	if err := s.DB.CreateUser(r.Context(), u); err != nil {
		http.Redirect(w, r, "/users?err="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/users?notice=User+created", http.StatusSeeOther)
}

func (s *Server) handleUserPassword(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	password := r.PostFormValue("password")
	if password == "" {
		http.Redirect(w, r, "/users?err=password+required", http.StatusSeeOther)
		return
	}
	hash, _ := auth.HashPassword(password)
	if err := s.DB.UpdateUserPassword(r.Context(), id, hash); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/users?notice=Password+updated", http.StatusSeeOther)
}

func (s *Server) handleUserRole(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	role := models.Role(r.PostFormValue("role"))
	if role != models.RoleAdmin && role != models.RoleViewer {
		http.Redirect(w, r, "/users?err=invalid+role", http.StatusSeeOther)
		return
	}
	if role == models.RoleViewer {
		// guard: ensure at least one admin remains
		me, _ := s.DB.GetUserByID(r.Context(), id)
		if me != nil && me.Role == models.RoleAdmin {
			n, _ := s.DB.CountAdmins(r.Context())
			if n <= 1 {
				http.Redirect(w, r, "/users?err=cannot+demote+the+last+admin", http.StatusSeeOther)
				return
			}
		}
	}
	if err := s.DB.UpdateUserRole(r.Context(), id, role); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/users?notice=Role+updated", http.StatusSeeOther)
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	target, err := s.DB.GetUserByID(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if target.Role == models.RoleAdmin {
		n, _ := s.DB.CountAdmins(r.Context())
		if n <= 1 {
			http.Redirect(w, r, "/users?err=cannot+delete+the+last+admin", http.StatusSeeOther)
			return
		}
	}
	if err := s.DB.DeleteUser(r.Context(), id); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/users?notice=User+deleted", http.StatusSeeOther)
}
