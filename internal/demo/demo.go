// Package demo seeds fictional client data on first run when DEMO_MODE is on.
package demo

import (
	"context"
	"log/slog"

	"github.com/webightwatch/webightwatch/internal/db"
	"github.com/webightwatch/webightwatch/internal/models"
)

type seed struct {
	name   string
	url    string
	checks []models.CheckType
	notes  string
	// optional content assertion to demo content check
	contentMustContain  string
	intentionallyBroken bool
}

func Seed(ctx context.Context, d *db.DB, log *slog.Logger) error {
	existing, err := d.ListTargets(ctx)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		log.Info("demo seed skipped: targets already exist", "count", len(existing))
		return nil
	}
	seeds := []seed{
		{"Acme Hotels (booking)", "https://example.com",
			[]models.CheckType{models.CheckHTTP, models.CheckSSL, models.CheckDNS, models.CheckLatency},
			"Public marketing + booking portal — fictional client.", "", false},
		{"Beta Wellness Resort (api)", "https://httpbin.org/status/200",
			[]models.CheckType{models.CheckHTTP, models.CheckLatency, models.CheckSSL},
			"Wellness booking API endpoint.", "", false},
		{"Gamma Logistics (status)", "https://www.google.com",
			[]models.CheckType{models.CheckHTTP, models.CheckSSL, models.CheckDNS, models.CheckLatency, models.CheckContent},
			"Logistics partner public site.", "Google", false},
		{"Delta Studios (cdn)", "https://github.com",
			[]models.CheckType{models.CheckHTTP, models.CheckSSL, models.CheckLatency},
			"Creative agency portfolio CDN-fronted site.", "", false},
		{"Epsilon Foods (api)", "https://httpbin.org/delay/3",
			[]models.CheckType{models.CheckHTTP, models.CheckLatency},
			"Slow-by-design endpoint to demonstrate latency alerts.", "", false},
		{"Zeta Travel (broken)", "https://this-domain-does-not-exist-987654321.example",
			[]models.CheckType{models.CheckHTTP, models.CheckDNS},
			"Intentionally failing target — demonstrates the down state and incident flow.", "", true},
		{"Theta Yoga (regional)", "https://httpbin.org/status/503",
			[]models.CheckType{models.CheckHTTP, models.CheckLatency},
			"Always returns 503 — shows HTTP status check failing.", "", true},
		{"Iota Coffee Roasters (marketing)", "https://www.cloudflare.com",
			[]models.CheckType{models.CheckHTTP, models.CheckSSL, models.CheckDNS, models.CheckLatency, models.CheckContent},
			"Boutique roaster's marketing site, fronted by a global CDN.", "Cloudflare", false},
		{"Kappa Books (catalog API)", "https://api.github.com",
			[]models.CheckType{models.CheckHTTP, models.CheckSSL, models.CheckLatency, models.CheckContent},
			"Public-facing catalog JSON API. Content check verifies the JSON envelope.", "current_user_url", false},
		{"Lambda Surf School (legacy)", "https://expired.badssl.com",
			[]models.CheckType{models.CheckHTTP, models.CheckSSL},
			"Legacy site with an expired SSL certificate — demonstrates SSL alerts.", "", true},
	}
	for _, s := range seeds {
		t := &models.Target{
			Name:          s.name,
			URL:           s.url,
			Notes:         s.notes,
			IntervalSec:   60,
			ChecksEnabled: map[models.CheckType]bool{},
			Config:        models.DefaultTargetConfig(),
			Alerts:        models.DefaultAlertConfig(),
		}
		for _, c := range s.checks {
			t.ChecksEnabled[c] = true
		}
		if s.contentMustContain != "" {
			t.Config.Content.MustContain = s.contentMustContain
		}
		// Demo: shorter latency threshold so the slow target alerts
		if s.url == "https://httpbin.org/delay/3" {
			t.Config.Latency.ThresholdMs = 1500
			t.Config.Latency.ConsecutiveFails = 2
		}
		if err := d.CreateTarget(ctx, t); err != nil {
			log.Error("demo seed target", "name", s.name, "err", err)
		} else {
			log.Info("demo seeded target", "name", s.name)
		}
	}
	return nil
}
