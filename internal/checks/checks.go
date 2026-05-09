// Package checks executes the five supported check types against a target.
//
// Each check returns a *models.CheckResult; the runner does not persist
// results — that is the scheduler's job.
package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webightwatch/webightwatch/internal/models"
)

type Runner struct {
	UserAgent string
}

func NewRunner() *Runner {
	return &Runner{UserAgent: "WebightWatch/1.0 (+https://github.com/webightwatch/webightwatch)"}
}

func (r *Runner) Run(ctx context.Context, t *models.Target, ct models.CheckType) *models.CheckResult {
	res := &models.CheckResult{
		ID:        uuid.New(),
		TargetID:  t.ID,
		CheckType: ct,
		RanAt:     time.Now().UTC(),
		Extra:     map[string]any{},
	}
	switch ct {
	case models.CheckHTTP:
		r.runHTTP(ctx, t, res)
	case models.CheckSSL:
		r.runSSL(ctx, t, res)
	case models.CheckDNS:
		r.runDNS(ctx, t, res)
	case models.CheckContent:
		r.runContent(ctx, t, res)
	case models.CheckLatency:
		r.runLatency(ctx, t, res)
	default:
		res.Status = models.StatusError
		res.Detail = "unknown check type"
	}
	return res
}

func (r *Runner) httpClient(timeout time.Duration, follow bool) *http.Client {
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
		DisableKeepAlives:     true,
	}
	c := &http.Client{Transport: tr, Timeout: timeout}
	if !follow {
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return c
}

func (r *Runner) runHTTP(ctx context.Context, t *models.Target, res *models.CheckResult) {
	cfg := t.Config.HTTP
	method := cfg.Method
	if method == "" {
		method = "GET"
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := r.httpClient(timeout, cfg.FollowRedirects)
	req, err := http.NewRequestWithContext(ctx, method, t.URL, nil)
	if err != nil {
		res.Status = models.StatusError
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", r.UserAgent)
	req.Header.Set("Accept", "*/*")

	start := time.Now()
	resp, err := client.Do(req)
	res.LatencyMs = int(time.Since(start).Milliseconds())
	if err != nil {
		res.Status = models.StatusFail
		res.Detail = err.Error()
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	res.StatusCode = resp.StatusCode
	expected := cfg.ExpectedStatus
	if len(expected) == 0 {
		expected = []int{200}
	}
	matched := false
	for _, code := range expected {
		if code == resp.StatusCode {
			matched = true
			break
		}
	}
	if matched {
		res.Status = models.StatusPass
		res.Detail = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	} else {
		res.Status = models.StatusFail
		res.Detail = fmt.Sprintf("expected %v, got %d %s", expected, resp.StatusCode, http.StatusText(resp.StatusCode))
	}
}

func (r *Runner) runSSL(ctx context.Context, t *models.Target, res *models.CheckResult) {
	u, err := url.Parse(t.URL)
	if err != nil {
		res.Status = models.StatusError
		res.Detail = "invalid URL"
		return
	}
	if u.Scheme != "https" {
		res.Status = models.StatusPass
		res.Detail = "non-HTTPS target — SSL check skipped"
		res.Extra["skipped"] = true
		return
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host = host + ":443"
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	deadline, _ := ctx.Deadline()
	if deadline.IsZero() {
		deadline = time.Now().Add(15 * time.Second)
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		res.Status = models.StatusFail
		res.Detail = "dial: " + err.Error()
		return
	}
	defer rawConn.Close()
	rawConn.SetDeadline(deadline)
	conn := tls.Client(rawConn, &tls.Config{ServerName: hostnameOnly(u.Host), MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		res.Status = models.StatusFail
		res.Detail = "tls handshake: " + err.Error()
		return
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		res.Status = models.StatusFail
		res.Detail = "no peer certificates"
		return
	}
	cert := state.PeerCertificates[0]
	now := time.Now()
	daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)
	res.Extra["expires_at"] = cert.NotAfter.Format(time.RFC3339)
	res.Extra["days_left"] = daysLeft
	res.Extra["issuer"] = cert.Issuer.CommonName
	res.Extra["subject"] = cert.Subject.CommonName
	if now.After(cert.NotAfter) {
		res.Status = models.StatusFail
		res.Detail = fmt.Sprintf("expired %s", cert.NotAfter.Format(time.RFC3339))
		return
	}
	res.Status = models.StatusPass
	res.Detail = fmt.Sprintf("expires in %d days (%s)", daysLeft, cert.NotAfter.Format("2006-01-02"))
}

func hostnameOnly(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func (r *Runner) runDNS(ctx context.Context, t *models.Target, res *models.CheckResult) {
	u, err := url.Parse(t.URL)
	if err != nil {
		res.Status = models.StatusError
		res.Detail = "invalid URL"
		return
	}
	host := hostnameOnly(u.Host)
	if host == "" {
		res.Status = models.StatusError
		res.Detail = "no hostname"
		return
	}
	resolver := net.DefaultResolver
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := resolver.LookupIPAddr(dctx, host)
	if err != nil {
		res.Status = models.StatusFail
		res.Detail = err.Error()
		return
	}
	got := make([]string, 0, len(ips))
	for _, ip := range ips {
		got = append(got, ip.IP.String())
	}
	sort.Strings(got)
	res.Extra["ips"] = got
	if len(t.Config.DNS.ExpectedIPs) > 0 {
		expected := append([]string{}, t.Config.DNS.ExpectedIPs...)
		sort.Strings(expected)
		if !equalStringSets(expected, got) {
			res.Status = models.StatusFail
			res.Detail = fmt.Sprintf("expected %v, got %v", expected, got)
			return
		}
	}
	res.Status = models.StatusPass
	res.Detail = fmt.Sprintf("resolved %d address(es): %s", len(got), strings.Join(got, ", "))
}

func equalStringSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (r *Runner) runContent(ctx context.Context, t *models.Target, res *models.CheckResult) {
	cfg := t.Config.Content
	httpCfg := t.Config.HTTP
	timeout := time.Duration(httpCfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := r.httpClient(timeout, true)
	req, err := http.NewRequestWithContext(ctx, "GET", t.URL, nil)
	if err != nil {
		res.Status = models.StatusError
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", r.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		res.Status = models.StatusFail
		res.Detail = err.Error()
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		res.Status = models.StatusFail
		res.Detail = "read body: " + err.Error()
		return
	}
	if cfg.MustContain == "" {
		res.Status = models.StatusPass
		res.Detail = "no content assertion configured"
		return
	}
	bodyStr := string(body)
	matched := false
	if cfg.IsRegex {
		re, err := regexp.Compile(cfg.MustContain)
		if err != nil {
			res.Status = models.StatusError
			res.Detail = "invalid regex: " + err.Error()
			return
		}
		matched = re.MatchString(bodyStr)
	} else {
		matched = strings.Contains(bodyStr, cfg.MustContain)
	}
	if matched {
		res.Status = models.StatusPass
		res.Detail = "content match"
	} else {
		res.Status = models.StatusFail
		res.Detail = "expected content not found"
	}
}

func (r *Runner) runLatency(ctx context.Context, t *models.Target, res *models.CheckResult) {
	cfg := t.Config.Latency
	httpCfg := t.Config.HTTP
	timeout := time.Duration(httpCfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	threshold := cfg.ThresholdMs
	if threshold <= 0 {
		threshold = 2000
	}
	client := r.httpClient(timeout, true)
	req, err := http.NewRequestWithContext(ctx, "GET", t.URL, nil)
	if err != nil {
		res.Status = models.StatusError
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", r.UserAgent)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.Status = models.StatusFail
		res.LatencyMs = int(time.Since(start).Milliseconds())
		res.Detail = err.Error()
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	res.LatencyMs = int(time.Since(start).Milliseconds())
	res.StatusCode = resp.StatusCode
	res.Extra["threshold_ms"] = threshold
	if res.LatencyMs > threshold {
		res.Status = models.StatusFail
		res.Detail = fmt.Sprintf("%dms > %dms threshold", res.LatencyMs, threshold)
	} else {
		res.Status = models.StatusPass
		res.Detail = fmt.Sprintf("%dms", res.LatencyMs)
	}
}
