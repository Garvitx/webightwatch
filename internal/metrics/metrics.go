// Package metrics exposes minimal Prometheus-style operational counters.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
)

type Metrics struct {
	mu          sync.Mutex
	checks      map[string]map[string]*atomic.Int64 // [type][status] -> count
	alerts      map[string]map[string]*atomic.Int64 // [channel][outcome] -> count
	checkErrors atomic.Int64
}

func New() *Metrics {
	return &Metrics{
		checks: map[string]map[string]*atomic.Int64{},
		alerts: map[string]map[string]*atomic.Int64{},
	}
}

func (m *Metrics) IncCheck(checkType, status string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inner, ok := m.checks[checkType]
	if !ok {
		inner = map[string]*atomic.Int64{}
		m.checks[checkType] = inner
	}
	c, ok := inner[status]
	if !ok {
		c = &atomic.Int64{}
		inner[status] = c
	}
	c.Add(1)
	if status == "error" {
		m.checkErrors.Add(1)
	}
}

func (m *Metrics) IncAlert(channel, outcome string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inner, ok := m.alerts[channel]
	if !ok {
		inner = map[string]*atomic.Int64{}
		m.alerts[channel] = inner
	}
	c, ok := inner[outcome]
	if !ok {
		c = &atomic.Int64{}
		inner[outcome] = c
	}
	c.Add(1)
}

func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		m.write(w)
	})
}

func (m *Metrics) write(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fmt.Fprintln(w, "# HELP ww_checks_total Total checks executed by type and status")
	fmt.Fprintln(w, "# TYPE ww_checks_total counter")
	types := make([]string, 0, len(m.checks))
	for t := range m.checks {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		statuses := make([]string, 0, len(m.checks[t]))
		for s := range m.checks[t] {
			statuses = append(statuses, s)
		}
		sort.Strings(statuses)
		for _, s := range statuses {
			fmt.Fprintf(w, "ww_checks_total{type=%q,status=%q} %d\n", t, s, m.checks[t][s].Load())
		}
	}
	fmt.Fprintln(w, "# HELP ww_alerts_total Total alert dispatches by channel and outcome")
	fmt.Fprintln(w, "# TYPE ww_alerts_total counter")
	chans := make([]string, 0, len(m.alerts))
	for c := range m.alerts {
		chans = append(chans, c)
	}
	sort.Strings(chans)
	for _, c := range chans {
		outs := make([]string, 0, len(m.alerts[c]))
		for o := range m.alerts[c] {
			outs = append(outs, o)
		}
		sort.Strings(outs)
		for _, o := range outs {
			fmt.Fprintf(w, "ww_alerts_total{channel=%q,outcome=%q} %d\n", c, o, m.alerts[c][o].Load())
		}
	}
	fmt.Fprintln(w, "# HELP ww_check_errors_total Total internal check errors")
	fmt.Fprintln(w, "# TYPE ww_check_errors_total counter")
	fmt.Fprintf(w, "ww_check_errors_total %d\n", m.checkErrors.Load())
}
