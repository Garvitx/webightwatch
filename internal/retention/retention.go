// Package retention prunes old check results, alert events, and login attempts.
package retention

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/webightwatch/webightwatch/internal/db"
)

type Pruner struct {
	DB  *db.DB
	Log *slog.Logger
}

func New(d *db.DB, log *slog.Logger) *Pruner {
	return &Pruner{DB: d, Log: log}
}

// Run kicks off a daily prune loop until ctx is done. The first prune runs
// immediately so the demo doesn't show months-old records on first start.
func (p *Pruner) Run(ctx context.Context) {
	p.once(ctx)
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.once(ctx)
		}
	}
}

func (p *Pruner) once(ctx context.Context) {
	days := p.retentionDays(ctx)
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	if n, err := p.DB.PruneCheckResults(ctx, cutoff); err != nil {
		p.Log.Error("prune check_results", "err", err)
	} else if n > 0 {
		p.Log.Info("pruned check results", "count", n, "older_than", cutoff)
	}
	alertCutoff := time.Now().Add(-90 * 24 * time.Hour)
	if n, err := p.DB.PruneAlertEvents(ctx, alertCutoff); err != nil {
		p.Log.Error("prune alert_events", "err", err)
	} else if n > 0 {
		p.Log.Info("pruned alert events", "count", n)
	}
	loginCutoff := time.Now().Add(-7 * 24 * time.Hour)
	if n, err := p.DB.PruneLoginAttempts(ctx, loginCutoff); err != nil {
		p.Log.Error("prune login_attempts", "err", err)
	} else if n > 0 {
		p.Log.Info("pruned login attempts", "count", n)
	}
}

func (p *Pruner) retentionDays(ctx context.Context) int {
	v, err := p.DB.GetSetting(ctx, "retention.days")
	if err != nil || v == "" {
		return 30
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 30
	}
	return n
}
