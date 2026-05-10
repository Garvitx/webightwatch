# WebightWatch

**Self-hosted website monitoring** — Go + PostgreSQL, single static binary, multi-user dashboard, SMS + email alerts.

> **Live demo:** **https://webightwatch-demo.fly.dev** · viewer login `viewer` / `demo`

![Go](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791?logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)
![CI](https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white)
![Tests](https://img.shields.io/badge/tests-21_passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

WebightWatch continuously runs five kinds of checks against a configurable set of websites, stores results, opens/closes incidents on state transitions, and dispatches alerts to SMS and email channels with cooldown-based deduplication. It ships in two deployment forms — a private production instance for real client sites, and a public demo instance with seeded fictional clients — running **identical code** with only configuration differences.

## At a glance

- **Language / runtime:** Go 1.25, single static binary (~20 MB), templates and CSS embedded with `//go:embed`
- **Storage:** PostgreSQL 16, embedded SQL migrations applied on startup
- **Concurrency:** per-target goroutines, jittered scheduling, graceful shutdown, race-detector-clean
- **Auth:** Argon2id password hashing, DB-backed sessions, per-IP and per-user login rate limiting, admin/viewer RBAC
- **Alerts:** TextBee SMS + SMTP email, async dispatch with retry, cooldown dedup with state-change detection
- **Operability:** `/health`, Prometheus `/metrics`, structured JSON logs (`log/slog`), daily retention pruner
- **Deploy:** Docker, docker-compose, systemd unit with sandboxing, CyberPanel reverse-proxy snippet
- **CI:** GitHub Actions runs `gofmt`, `go vet`, build, and `go test -race -coverprofile`

## Try it locally (Docker)

```bash
docker compose up --build
```

Open http://localhost:8088 — sign in as `admin` / `changeme` (or `viewer` / `demo`). Demo mode auto-seeds 10 fictional client targets pointing to real public URLs (`example.com`, `httpbin.org`, `github.com`, `expired.badssl.com`, etc.) and suppresses outbound SMS/email so the demo is safe to share.

## Features

- Five check types per target, individually configurable:
  - **HTTP status** — expected status codes, method, timeout, redirect handling
  - **SSL certificate** — chain validity, expiry tracking, configurable warning thresholds
  - **DNS resolution** — optional comparison against expected IPs, change detection
  - **Content assertion** — substring or regex match in the response body
  - **Response latency** — threshold + N-consecutive-fails before alerting
- Per-target alert routing — pick SMS, email, both, or none for each event class (down, recovery, SSL-expiry, slow, content mismatch, DNS change)
- Cooldown-based deduplication so a flapping target doesn't spam channels
- Async, retried alert dispatch — slow channels don't block check execution
- Multi-user dashboard with **admin** and **viewer** roles
- Argon2id password hashing, session cookies, login rate limiting (per-IP and per-username)
- Polished dark-themed dashboard with overview, target detail (with latency chart), incidents and settings pages
- `/health` and Prometheus-format `/metrics` endpoints
- Daily retention pruner (raw results 30d, alert events 90d, incidents kept indefinitely)
- Single-binary deployment (templates and CSS are embedded)
- Graceful shutdown — in-flight checks complete or cancel cleanly

## Quick start (local)

```bash
# Spin up Postgres
docker run -d --name ww-pg -p 5432:5432 \
  -e POSTGRES_PASSWORD=devpw -e POSTGRES_DB=webightwatch postgres:16

export WW_DATABASE_URL='postgres://postgres:devpw@127.0.0.1:5432/webightwatch?sslmode=disable'
export WW_SESSION_SECRET="$(openssl rand -hex 32)"
export WW_DEMO_MODE=1
export WW_BOOTSTRAP_ADMIN_USER=admin
export WW_BOOTSTRAP_ADMIN_PASS=changeme

go run ./cmd/webightwatch
```

Open http://127.0.0.1:8088. Demo mode auto-creates a `viewer` / `demo` viewer login; the bootstrap admin is `admin` / `changeme`.

## Production deployment (Hostinger KVM4 + CyberPanel)

WebightWatch is designed to coexist with CyberPanel-managed PHP hosting on the same VPS. It binds to `127.0.0.1:8088` by default (no port collisions with 80/443/8090/7080) and is reverse-proxied through CyberPanel's OpenLiteSpeed/Nginx for a chosen subdomain.

### One-time prep

```bash
# Create a system user and a directory for the binary
sudo useradd --system --home /opt/webightwatch --shell /usr/sbin/nologin webightwatch
sudo mkdir -p /opt/webightwatch /etc/webightwatch
sudo chown webightwatch:webightwatch /opt/webightwatch

# Create a Postgres role + db (using the existing local Postgres)
sudo -u postgres psql <<'SQL'
CREATE ROLE webightwatch LOGIN PASSWORD 'change-me-strong';
CREATE DATABASE webightwatch OWNER webightwatch;
SQL
```

### Build and install

On a build host (or directly on the VPS with Go ≥ 1.25):

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -ldflags "-s -w" -o webightwatch ./cmd/webightwatch
scp webightwatch yourvps:/tmp/
```

On the VPS:

```bash
sudo mv /tmp/webightwatch /opt/webightwatch/webightwatch
sudo chmod +x /opt/webightwatch/webightwatch
sudo chown webightwatch:webightwatch /opt/webightwatch/webightwatch

# Environment file
sudo cp deploy/webightwatch.env.example /etc/webightwatch/webightwatch.env
sudo chmod 600 /etc/webightwatch/webightwatch.env
sudo chown webightwatch:webightwatch /etc/webightwatch/webightwatch.env
sudoedit /etc/webightwatch/webightwatch.env  # set DATABASE_URL, SESSION_SECRET

# systemd unit
sudo cp deploy/webightwatch.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now webightwatch
sudo journalctl -u webightwatch -f
```

### Reverse proxy through CyberPanel

In CyberPanel's vhost for the chosen subdomain (e.g. `monitor.example.com`):

1. **Issue an SSL cert** through CyberPanel (Let's Encrypt).
2. Open **vHost Conf** → **Rewrite Rules** (OLS) and add the snippet from `deploy/cyberpanel-nginx-snippet.conf`, pointing to `http://127.0.0.1:8088`.
3. Restart OLS.

The dashboard is now reachable at `https://monitor.example.com`.

### Bootstrap an admin

```bash
# Either set WW_BOOTSTRAP_ADMIN_USER/PASS in the env file (auto-creates on first run),
# or invoke the CLI:
sudo -u webightwatch /opt/webightwatch/webightwatch create-admin -u admin -p 'CHANGE-ME'
```

### Configure alert channels

Sign in as admin → **Settings**:

- **SMTP** — host, port (587 STARTTLS or 465 implicit TLS), credentials, From, default recipient
- **TextBee** — base URL (default `https://api.textbee.dev`), device ID, API key, default SMS recipient

Per-target alert routing is configured on each target's edit page.

## Public demo deployment

Run the same binary on a separate subdomain with `WW_DEMO_MODE=1`. The first start will:

- Create a `viewer` / `demo` viewer login (publicly documented)
- Seed 7 fictional client targets pointing to public reference URLs (`example.com`, `httpbin.org`, `github.com`, plus two intentionally failing targets so visitors see the down state)
- Mask credentials on the Settings page
- Suppress all outbound SMS/email — alerts are still recorded in the alert history for visibility

The admin login on the demo should still be set (via `WW_BOOTSTRAP_ADMIN_USER`/`_PASS`) and **its password kept private**.

## Configuration reference

| Variable | Required | Default | Description |
|---|---|---|---|
| `WW_DATABASE_URL` | yes | — | Postgres DSN |
| `WW_SESSION_SECRET` | yes | — | ≥16 chars, used as session secret |
| `WW_HTTP_ADDR` | no | `127.0.0.1:8088` | Listen address |
| `WW_DEMO_MODE` | no | `false` | `1`/`true` enables demo banner, seed, alert suppression |
| `WW_LOG_LEVEL` | no | `info` | `debug` / `info` / `warn` / `error` |
| `WW_BOOTSTRAP_ADMIN_USER` | no | — | Auto-create this admin on startup if absent |
| `WW_BOOTSTRAP_ADMIN_PASS` | no | — | Password for the bootstrap admin |
| `WW_TRUST_PROXY` | no | `true` | Honor `X-Forwarded-For` for client-IP detection |

CLI subcommands:

```
webightwatch                            # run server
webightwatch migrate                    # apply migrations and exit
webightwatch create-admin -u U -p P     # create an admin user
webightwatch version
webightwatch help
```

## Operational endpoints

- `GET /health` — JSON `{"status":"ok","checks_run":N}`; 503 if the DB is unreachable
- `GET /metrics` — Prometheus text format: `ww_checks_total{type,status}`, `ww_alerts_total{channel,outcome}`, `ww_check_errors_total`

## Architectural decisions

- **Go + PostgreSQL + single binary** — fits the brief (small footprint on a 1GB VPS), Go's static binary is trivial to deploy alongside CyberPanel, and PostgreSQL was already on the host.
- **`embed` for templates and CSS** — one binary, no static-asset directory to copy or sync. Templates live next to the server package so the embed path is local.
- **Argon2id for password hashing** — modern, GPU-resistant. Avoids the bcrypt 72-byte truncation footgun.
- **Session cookies in the database** (not JWTs) — admin can revoke a session by deleting a row; survives restarts because there's no in-memory state.
- **Per-target goroutine for the scheduler** — simplest correct concurrency model. Each target's loop is independent, so a hung check on one target cannot stall others. Per-check timeouts (30s) bound the worst case. Refresh-loop reconciles loops with the targets table every 15s.
- **Alert dedup uses a `(target_id, event_type)` table row** with `last_sent_at` and `last_value`. Cooldown logic is in `alerts.Dispatcher.Enqueue`. The "value" lets us distinguish "still down with same error" from "now failing differently" — different errors are surfaced even within cooldown.
- **Async alert dispatch via a buffered channel + worker goroutines** — slow SMTP doesn't block check execution. Retry with exponential backoff (3 attempts) and the failure is recorded in `alert_events` so it surfaces in the UI.
- **Demo mode is a single boolean** that:
  1. seeds fictional targets,
  2. shows a banner,
  3. masks/disables the credentials form, and
  4. routes all outbound alerts to a "logged but not sent" sink.
  No separate code paths, no risk of leaking real credentials in the demo build.
- **Latency chart is hand-rolled Canvas, not Chart.js** — no external JS dependency, faster page load, and the chart is intentionally simple.
- **Migrations live in plain SQL files** embedded with `//go:embed`. A tiny in-process runner tracks applied versions in `schema_migrations`. No external migration tool needed.
- **Incidents are derived from check results, not stored as a separate event stream.** Each tick: if any check is failing and there's no open incident → open one; if all pass and there's an open incident → close it. Simple, idempotent, easy to reason about.

## Testing

```bash
go test ./...
```

Tests cover:

- All five check types against `httptest.Server` — pass, fail, custom expected-status, regex content, latency thresholds, DNS resolution, SSL handshake against a self-signed cert
- Alert dedup logic — first-fire, suppression within cooldown, fire-after-cooldown, different-value-still-fires, different-events-are-independent
- Channel routing per event type

The `db` and `httpserver` packages don't have unit tests (they require Postgres); they're exercised end-to-end via the demo seed.

## What's intentionally not in v1

Per spec: no public status page, no synthetic browser checks, no SSO, no Slack/Telegram/PagerDuty, no on-call rotation, no anomaly detection, no public API, no multi-tenancy. Deliberately scoped — see "Out of Scope" in the spec.

## License

MIT.
