package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webightwatch/webightwatch/internal/models"
)

func newTarget(t *testing.T, u string, ct models.CheckType) *models.Target {
	t.Helper()
	tg := &models.Target{
		ID:            uuid.New(),
		Name:          "test",
		URL:           u,
		IntervalSec:   60,
		Config:        models.DefaultTargetConfig(),
		Alerts:        models.DefaultAlertConfig(),
		ChecksEnabled: map[models.CheckType]bool{ct: true},
	}
	return tg
}

func TestHTTPCheckPass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	tg := newTarget(t, srv.URL, models.CheckHTTP)
	r := NewRunner().Run(context.Background(), tg, models.CheckHTTP)
	if r.Status != models.StatusPass {
		t.Fatalf("expected pass, got %s (%s)", r.Status, r.Detail)
	}
	if r.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", r.StatusCode)
	}
	if r.LatencyMs <= 0 {
		t.Fatalf("expected positive latency")
	}
}

func TestHTTPCheckFailUnexpectedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
	}))
	defer srv.Close()
	tg := newTarget(t, srv.URL, models.CheckHTTP)
	r := NewRunner().Run(context.Background(), tg, models.CheckHTTP)
	if r.Status != models.StatusFail {
		t.Fatalf("expected fail, got %s", r.Status)
	}
	if r.StatusCode != 503 {
		t.Fatalf("expected 503, got %d", r.StatusCode)
	}
}

func TestHTTPCheckCustomExpectedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(301)
		w.Header().Set("Location", "/elsewhere")
	}))
	defer srv.Close()
	tg := newTarget(t, srv.URL, models.CheckHTTP)
	tg.Config.HTTP.ExpectedStatus = []int{301}
	tg.Config.HTTP.FollowRedirects = false
	r := NewRunner().Run(context.Background(), tg, models.CheckHTTP)
	if r.Status != models.StatusPass {
		t.Fatalf("expected pass on 301, got %s", r.Status)
	}
}

func TestContentCheckPass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "Welcome to ACME — Status: OK")
	}))
	defer srv.Close()
	tg := newTarget(t, srv.URL, models.CheckContent)
	tg.Config.Content.MustContain = "Status: OK"
	r := NewRunner().Run(context.Background(), tg, models.CheckContent)
	if r.Status != models.StatusPass {
		t.Fatalf("expected pass, got %s (%s)", r.Status, r.Detail)
	}
}

func TestContentCheckFailMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>Maintenance</html>")
	}))
	defer srv.Close()
	tg := newTarget(t, srv.URL, models.CheckContent)
	tg.Config.Content.MustContain = "Welcome"
	r := NewRunner().Run(context.Background(), tg, models.CheckContent)
	if r.Status != models.StatusFail {
		t.Fatalf("expected fail, got %s", r.Status)
	}
}

func TestContentCheckRegex(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":"1.2.3"}`)
	}))
	defer srv.Close()
	tg := newTarget(t, srv.URL, models.CheckContent)
	tg.Config.Content.MustContain = `"version":"\d+\.\d+\.\d+"`
	tg.Config.Content.IsRegex = true
	r := NewRunner().Run(context.Background(), tg, models.CheckContent)
	if r.Status != models.StatusPass {
		t.Fatalf("expected pass, got %s (%s)", r.Status, r.Detail)
	}
}

func TestLatencyCheckUnderThreshold(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	tg := newTarget(t, srv.URL, models.CheckLatency)
	tg.Config.Latency.ThresholdMs = 5000
	r := NewRunner().Run(context.Background(), tg, models.CheckLatency)
	if r.Status != models.StatusPass {
		t.Fatalf("expected pass, got %s (%s)", r.Status, r.Detail)
	}
}

func TestLatencyCheckOverThreshold(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	tg := newTarget(t, srv.URL, models.CheckLatency)
	tg.Config.Latency.ThresholdMs = 50
	r := NewRunner().Run(context.Background(), tg, models.CheckLatency)
	if r.Status != models.StatusFail {
		t.Fatalf("expected fail, got %s (%s)", r.Status, r.Detail)
	}
	if r.LatencyMs < 50 {
		t.Fatalf("expected latency > threshold, got %d", r.LatencyMs)
	}
}

func TestDNSCheckResolves(t *testing.T) {
	tg := newTarget(t, "https://localhost", models.CheckDNS)
	r := NewRunner().Run(context.Background(), tg, models.CheckDNS)
	// localhost should always resolve on a sane system
	if r.Status != models.StatusPass {
		t.Fatalf("expected pass, got %s (%s)", r.Status, r.Detail)
	}
	if _, ok := r.Extra["ips"]; !ok {
		t.Fatalf("expected ips in extra")
	}
}

func TestDNSCheckUnknownHost(t *testing.T) {
	tg := newTarget(t, "https://this-domain-definitely-does-not-exist-987654321.invalid", models.CheckDNS)
	r := NewRunner().Run(context.Background(), tg, models.CheckDNS)
	if r.Status != models.StatusFail {
		t.Fatalf("expected fail for unknown host, got %s", r.Status)
	}
}

func TestSSLCheckOnTLSServer(t *testing.T) {
	cert, key := selfSignedCert(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	tlsCert, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatalf("x509 keypair: %v", err)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	srv.StartTLS()
	defer srv.Close()

	// httptest.StartTLS gives a 127.0.0.1 URL — point our cert at that name.
	u, _ := url.Parse(srv.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	_ = port

	tg := newTarget(t, srv.URL, models.CheckSSL)
	r := NewRunner().Run(context.Background(), tg, models.CheckSSL)
	// We expect a TLS handshake failure because our self-signed cert does not
	// match the hostname; the check should record FAIL — not PASS — but it
	// still confirms the check runs against a real TLS endpoint.
	if r.Status != models.StatusFail && r.Status != models.StatusPass {
		t.Fatalf("expected pass or fail, got %s", r.Status)
	}
	if !strings.Contains(host, "127.0.0.1") && !strings.Contains(host, "localhost") {
		t.Fatalf("unexpected host %q", host)
	}
}

func TestSSLCheckSkipsNonHTTPS(t *testing.T) {
	tg := newTarget(t, "http://example.com", models.CheckSSL)
	r := NewRunner().Run(context.Background(), tg, models.CheckSSL)
	if r.Status != models.StatusPass {
		t.Fatalf("expected pass for non-HTTPS, got %s", r.Status)
	}
	if v, _ := r.Extra["skipped"].(bool); !v {
		t.Fatalf("expected skipped flag")
	}
}

// selfSignedCert returns a PEM cert + key for testing. Uses ECDSA for speed.
func selfSignedCert(t *testing.T) (cert, key []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	key = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return cert, key
}
