package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/webightwatch/webightwatch/internal/models"
)

var ErrNotFound = errors.New("not found")

// User queries

func (d *DB) CreateUser(ctx context.Context, u *models.User) error {
	if u.ID == uuid.Nil {
		u.ID = uuid.New()
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO users(id, username, password_hash, role, created_at) VALUES($1,$2,$3,$4,$5)`,
		u.ID, u.Username, u.PasswordHash, string(u.Role), u.CreatedAt)
	return err
}

func (d *DB) GetUserByUsername(ctx context.Context, username string) (*models.User, error) {
	row := d.Pool.QueryRow(ctx,
		`SELECT id, username, password_hash, role, created_at FROM users WHERE username=$1`, username)
	u := &models.User{}
	var role string
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &u.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.Role = models.Role(role)
	return u, nil
}

func (d *DB) GetUserByID(ctx context.Context, id uuid.UUID) (*models.User, error) {
	row := d.Pool.QueryRow(ctx,
		`SELECT id, username, password_hash, role, created_at FROM users WHERE id=$1`, id)
	u := &models.User{}
	var role string
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &u.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.Role = models.Role(role)
	return u, nil
}

func (d *DB) ListUsers(ctx context.Context) ([]*models.User, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT id, username, password_hash, role, created_at FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.User{}
	for rows.Next() {
		u := &models.User{}
		var role string
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &u.CreatedAt); err != nil {
			return nil, err
		}
		u.Role = models.Role(role)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (d *DB) UpdateUserPassword(ctx context.Context, id uuid.UUID, hash string) error {
	_, err := d.Pool.Exec(ctx, `UPDATE users SET password_hash=$1 WHERE id=$2`, hash, id)
	return err
}

func (d *DB) UpdateUserRole(ctx context.Context, id uuid.UUID, role models.Role) error {
	_, err := d.Pool.Exec(ctx, `UPDATE users SET role=$1 WHERE id=$2`, string(role), id)
	return err
}

func (d *DB) DeleteUser(ctx context.Context, id uuid.UUID) error {
	_, err := d.Pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, id)
	return err
}

func (d *DB) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role='admin'`).Scan(&n)
	return n, err
}

// Sessions

func (d *DB) CreateSession(ctx context.Context, token string, userID uuid.UUID, expires time.Time) error {
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO sessions(token, user_id, expires_at) VALUES($1,$2,$3)`, token, userID, expires)
	return err
}

func (d *DB) GetSession(ctx context.Context, token string) (uuid.UUID, time.Time, error) {
	var uid uuid.UUID
	var exp time.Time
	err := d.Pool.QueryRow(ctx,
		`SELECT user_id, expires_at FROM sessions WHERE token=$1`, token).Scan(&uid, &exp)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, time.Time{}, ErrNotFound
		}
		return uuid.Nil, time.Time{}, err
	}
	return uid, exp, nil
}

func (d *DB) DeleteSession(ctx context.Context, token string) error {
	_, err := d.Pool.Exec(ctx, `DELETE FROM sessions WHERE token=$1`, token)
	return err
}

func (d *DB) PurgeExpiredSessions(ctx context.Context) error {
	_, err := d.Pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < NOW()`)
	return err
}

// Login attempts (rate limiting)

func (d *DB) RecordLoginAttempt(ctx context.Context, ip, username string, success bool) error {
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO login_attempts(ip, username, success) VALUES($1,$2,$3)`, ip, username, success)
	return err
}

func (d *DB) RecentFailedLoginCount(ctx context.Context, ip, username string, window time.Duration) (int, int, error) {
	var byIP, byUser int
	err := d.Pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM login_attempts WHERE success=false AND ip=$1 AND attempted_at > NOW()-$2::interval`,
		ip, fmt.Sprintf("%d seconds", int(window.Seconds()))).Scan(&byIP)
	if err != nil {
		return 0, 0, err
	}
	if username != "" {
		err = d.Pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM login_attempts WHERE success=false AND username=$1 AND attempted_at > NOW()-$2::interval`,
			username, fmt.Sprintf("%d seconds", int(window.Seconds()))).Scan(&byUser)
		if err != nil {
			return 0, 0, err
		}
	}
	return byIP, byUser, nil
}

// Targets

func (d *DB) CreateTarget(ctx context.Context, t *models.Target) error {
	if t.ID == uuid.Nil {
		t.ID = uuid.New()
	}
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	enabled, _ := json.Marshal(t.ChecksEnabled)
	cfg, _ := json.Marshal(t.Config)
	alerts, _ := json.Marshal(t.Alerts)
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO targets(id, name, url, notes, interval_sec, paused, checks_enabled, config, alerts, created_at, updated_at)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		t.ID, t.Name, t.URL, t.Notes, t.IntervalSec, t.Paused, enabled, cfg, alerts, t.CreatedAt, t.UpdatedAt)
	return err
}

func (d *DB) UpdateTarget(ctx context.Context, t *models.Target) error {
	t.UpdatedAt = time.Now().UTC()
	enabled, _ := json.Marshal(t.ChecksEnabled)
	cfg, _ := json.Marshal(t.Config)
	alerts, _ := json.Marshal(t.Alerts)
	_, err := d.Pool.Exec(ctx,
		`UPDATE targets SET name=$1, url=$2, notes=$3, interval_sec=$4, paused=$5,
			checks_enabled=$6, config=$7, alerts=$8, updated_at=$9 WHERE id=$10`,
		t.Name, t.URL, t.Notes, t.IntervalSec, t.Paused, enabled, cfg, alerts, t.UpdatedAt, t.ID)
	return err
}

func (d *DB) DeleteTarget(ctx context.Context, id uuid.UUID) error {
	_, err := d.Pool.Exec(ctx, `DELETE FROM targets WHERE id=$1`, id)
	return err
}

func scanTarget(row pgx.Row) (*models.Target, error) {
	t := &models.Target{}
	var enabled, cfg, alerts []byte
	err := row.Scan(&t.ID, &t.Name, &t.URL, &t.Notes, &t.IntervalSec, &t.Paused,
		&enabled, &cfg, &alerts, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	t.ChecksEnabled = map[models.CheckType]bool{}
	if len(enabled) > 0 {
		_ = json.Unmarshal(enabled, &t.ChecksEnabled)
	}
	t.Config = models.DefaultTargetConfig()
	if len(cfg) > 0 {
		_ = json.Unmarshal(cfg, &t.Config)
	}
	t.Alerts = models.DefaultAlertConfig()
	if len(alerts) > 0 {
		_ = json.Unmarshal(alerts, &t.Alerts)
	}
	return t, nil
}

func (d *DB) GetTarget(ctx context.Context, id uuid.UUID) (*models.Target, error) {
	row := d.Pool.QueryRow(ctx,
		`SELECT id, name, url, notes, interval_sec, paused, checks_enabled, config, alerts, created_at, updated_at
		 FROM targets WHERE id=$1`, id)
	t, err := scanTarget(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return t, nil
}

func (d *DB) ListTargets(ctx context.Context) ([]*models.Target, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT id, name, url, notes, interval_sec, paused, checks_enabled, config, alerts, created_at, updated_at
		 FROM targets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.Target{}
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Check results

func (d *DB) RecordCheckResult(ctx context.Context, r *models.CheckResult) error {
	if r.ID == uuid.Nil {
		r.ID = uuid.New()
	}
	if r.RanAt.IsZero() {
		r.RanAt = time.Now().UTC()
	}
	extra, _ := json.Marshal(r.Extra)
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO check_results(id, target_id, check_type, status, latency_ms, status_code, detail, extra, ran_at)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		r.ID, r.TargetID, string(r.CheckType), string(r.Status), r.LatencyMs, r.StatusCode, r.Detail, extra, r.RanAt)
	return err
}

func scanResult(row pgx.Row) (*models.CheckResult, error) {
	r := &models.CheckResult{}
	var ct, status string
	var extra []byte
	err := row.Scan(&r.ID, &r.TargetID, &ct, &status, &r.LatencyMs, &r.StatusCode, &r.Detail, &extra, &r.RanAt)
	if err != nil {
		return nil, err
	}
	r.CheckType = models.CheckType(ct)
	r.Status = models.CheckStatus(status)
	r.Extra = map[string]any{}
	if len(extra) > 0 {
		_ = json.Unmarshal(extra, &r.Extra)
	}
	return r, nil
}

func (d *DB) ListResultsForTarget(ctx context.Context, targetID uuid.UUID, limit int) ([]*models.CheckResult, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT id, target_id, check_type, status, latency_ms, status_code, detail, extra, ran_at
		 FROM check_results WHERE target_id=$1 ORDER BY ran_at DESC LIMIT $2`, targetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.CheckResult{}
	for rows.Next() {
		r, err := scanResult(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) ListLatencyResults(ctx context.Context, targetID uuid.UUID, since time.Time) ([]*models.CheckResult, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT id, target_id, check_type, status, latency_ms, status_code, detail, extra, ran_at
		 FROM check_results
		 WHERE target_id=$1 AND check_type=$2 AND ran_at >= $3
		 ORDER BY ran_at ASC`, targetID, string(models.CheckHTTP), since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.CheckResult{}
	for rows.Next() {
		r, err := scanResult(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) LastResults(ctx context.Context, targetID uuid.UUID) (map[models.CheckType]*models.CheckResult, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT DISTINCT ON (check_type)
		    id, target_id, check_type, status, latency_ms, status_code, detail, extra, ran_at
		 FROM check_results WHERE target_id=$1
		 ORDER BY check_type, ran_at DESC`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[models.CheckType]*models.CheckResult{}
	for rows.Next() {
		r, err := scanResult(rows)
		if err != nil {
			return nil, err
		}
		out[r.CheckType] = r
	}
	return out, rows.Err()
}

func (d *DB) RecentConsecutiveLatencyFails(ctx context.Context, targetID uuid.UUID, n int) (int, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT status FROM check_results
		 WHERE target_id=$1 AND check_type=$2
		 ORDER BY ran_at DESC LIMIT $3`,
		targetID, string(models.CheckLatency), n)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return 0, err
		}
		if s == string(models.StatusFail) {
			count++
		} else {
			break
		}
	}
	return count, rows.Err()
}

// Incidents

func (d *DB) OpenIncident(ctx context.Context, i *models.Incident) error {
	if i.ID == uuid.Nil {
		i.ID = uuid.New()
	}
	if i.StartedAt.IsZero() {
		i.StartedAt = time.Now().UTC()
	}
	types := make([]string, len(i.AffectedTypes))
	for j, t := range i.AffectedTypes {
		types[j] = string(t)
	}
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO incidents(id, target_id, started_at, affected_types, last_detail)
		 VALUES($1,$2,$3,$4,$5)`,
		i.ID, i.TargetID, i.StartedAt, types, i.LastDetail)
	return err
}

func (d *DB) UpdateIncidentTypes(ctx context.Context, id uuid.UUID, types []models.CheckType, detail string) error {
	strs := make([]string, len(types))
	for i, t := range types {
		strs[i] = string(t)
	}
	_, err := d.Pool.Exec(ctx,
		`UPDATE incidents SET affected_types=$1, last_detail=$2 WHERE id=$3`,
		strs, detail, id)
	return err
}

func (d *DB) CloseIncident(ctx context.Context, id uuid.UUID, endedAt time.Time) error {
	_, err := d.Pool.Exec(ctx, `UPDATE incidents SET ended_at=$1 WHERE id=$2 AND ended_at IS NULL`, endedAt, id)
	return err
}

func (d *DB) GetOpenIncident(ctx context.Context, targetID uuid.UUID) (*models.Incident, error) {
	row := d.Pool.QueryRow(ctx,
		`SELECT i.id, i.target_id, t.name, i.started_at, i.ended_at, i.affected_types, i.last_detail
		 FROM incidents i JOIN targets t ON t.id=i.target_id
		 WHERE i.target_id=$1 AND i.ended_at IS NULL
		 ORDER BY i.started_at DESC LIMIT 1`, targetID)
	return scanIncident(row)
}

func scanIncident(row pgx.Row) (*models.Incident, error) {
	i := &models.Incident{}
	var types []string
	if err := row.Scan(&i.ID, &i.TargetID, &i.TargetName, &i.StartedAt, &i.EndedAt, &types, &i.LastDetail); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	i.AffectedTypes = make([]models.CheckType, len(types))
	for j, s := range types {
		i.AffectedTypes[j] = models.CheckType(s)
	}
	return i, nil
}

func (d *DB) ListIncidents(ctx context.Context, openOnly bool, limit int) ([]*models.Incident, error) {
	q := `SELECT i.id, i.target_id, t.name, i.started_at, i.ended_at, i.affected_types, i.last_detail
	      FROM incidents i JOIN targets t ON t.id=i.target_id`
	args := []any{}
	if openOnly {
		q += ` WHERE i.ended_at IS NULL`
	}
	q += ` ORDER BY i.started_at DESC LIMIT $1`
	args = append(args, limit)
	rows, err := d.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.Incident{}
	for rows.Next() {
		i, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (d *DB) ListIncidentsForTarget(ctx context.Context, targetID uuid.UUID, limit int) ([]*models.Incident, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT i.id, i.target_id, t.name, i.started_at, i.ended_at, i.affected_types, i.last_detail
		 FROM incidents i JOIN targets t ON t.id=i.target_id
		 WHERE i.target_id=$1 ORDER BY i.started_at DESC LIMIT $2`, targetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.Incident{}
	for rows.Next() {
		i, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// Alert events + state

func (d *DB) RecordAlertEvent(ctx context.Context, e *models.AlertEvent) error {
	if e.ID == uuid.Nil {
		e.ID = uuid.New()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO alert_events(id, target_id, target_name, event_type, channel, recipient, subject, body, success, error, created_at)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		e.ID, nullableUUID(e.TargetID), e.TargetName, e.EventType, e.Channel, e.Recipient, e.Subject, e.Body, e.Success, e.Error, e.CreatedAt)
	return err
}

func nullableUUID(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

func (d *DB) ListAlertEvents(ctx context.Context, limit int) ([]*models.AlertEvent, error) {
	rows, err := d.Pool.Query(ctx,
		`SELECT id, COALESCE(target_id, '00000000-0000-0000-0000-000000000000'::uuid), target_name, event_type, channel, recipient, subject, body, success, error, created_at
		 FROM alert_events ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*models.AlertEvent{}
	for rows.Next() {
		e := &models.AlertEvent{}
		if err := rows.Scan(&e.ID, &e.TargetID, &e.TargetName, &e.EventType, &e.Channel, &e.Recipient, &e.Subject, &e.Body, &e.Success, &e.Error, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (d *DB) GetAlertState(ctx context.Context, targetID uuid.UUID, eventType string) (lastSent *time.Time, lastValue string, err error) {
	row := d.Pool.QueryRow(ctx,
		`SELECT last_sent_at, last_value FROM alert_state WHERE target_id=$1 AND event_type=$2`, targetID, eventType)
	var t *time.Time
	var v string
	if err := row.Scan(&t, &v); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", nil
		}
		return nil, "", err
	}
	return t, v, nil
}

func (d *DB) SetAlertState(ctx context.Context, targetID uuid.UUID, eventType string, sentAt time.Time, value string) error {
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO alert_state(target_id, event_type, last_sent_at, last_value)
		 VALUES($1,$2,$3,$4)
		 ON CONFLICT (target_id, event_type) DO UPDATE SET last_sent_at=EXCLUDED.last_sent_at, last_value=EXCLUDED.last_value`,
		targetID, eventType, sentAt, value)
	return err
}

// Settings

func (d *DB) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := d.Pool.QueryRow(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&v)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return v, nil
}

func (d *DB) GetSettings(ctx context.Context, prefix string) (map[string]string, error) {
	rows, err := d.Pool.Query(ctx, `SELECT key, value FROM settings WHERE key LIKE $1`, prefix+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[strings.TrimPrefix(k, prefix)] = v
	}
	return out, rows.Err()
}

func (d *DB) SetSetting(ctx context.Context, key, value string) error {
	_, err := d.Pool.Exec(ctx,
		`INSERT INTO settings(key, value) VALUES($1,$2)
		 ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, updated_at=NOW()`,
		key, value)
	return err
}

// Retention

func (d *DB) PruneCheckResults(ctx context.Context, before time.Time) (int64, error) {
	tag, err := d.Pool.Exec(ctx, `DELETE FROM check_results WHERE ran_at < $1`, before)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (d *DB) PruneAlertEvents(ctx context.Context, before time.Time) (int64, error) {
	tag, err := d.Pool.Exec(ctx, `DELETE FROM alert_events WHERE created_at < $1`, before)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (d *DB) PruneLoginAttempts(ctx context.Context, before time.Time) (int64, error) {
	tag, err := d.Pool.Exec(ctx, `DELETE FROM login_attempts WHERE attempted_at < $1`, before)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
