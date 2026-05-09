package alerts

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/webightwatch/webightwatch/internal/models"
)

// fakeStore implements the dispatcher's Store interface in memory.
type fakeStore struct {
	mu     sync.Mutex
	state  map[string]stateRow
	events []*models.AlertEvent
}

type stateRow struct {
	sentAt time.Time
	value  string
}

func newFakeStore() *fakeStore { return &fakeStore{state: map[string]stateRow{}} }

func key(id uuid.UUID, ev string) string { return id.String() + "|" + ev }

func (f *fakeStore) GetAlertState(_ context.Context, id uuid.UUID, ev string) (*time.Time, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.state[key(id, ev)]
	if !ok {
		return nil, "", nil
	}
	t := r.sentAt
	return &t, r.value, nil
}

func (f *fakeStore) SetAlertState(_ context.Context, id uuid.UUID, ev string, t time.Time, v string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state[key(id, ev)] = stateRow{sentAt: t, value: v}
	return nil
}

func (f *fakeStore) RecordAlertEvent(_ context.Context, e *models.AlertEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
	return nil
}

func newDispatcher(store Store) *Dispatcher {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := NewDispatcher(store, log, func() *Settings {
		return &Settings{DemoMode: true}
	})
	return d
}

func newTestTarget(cooldownMin int) *models.Target {
	return &models.Target{
		ID:   uuid.New(),
		Name: "test",
		Alerts: models.AlertConfig{
			DownEmail:       true,
			RecoveryEmail:   true,
			CooldownMinutes: cooldownMin,
		},
	}
}

func TestEnqueueFiresFirstTime(t *testing.T) {
	store := newFakeStore()
	d := newDispatcher(store)
	tg := newTestTarget(30)
	if !d.Enqueue(context.Background(), tg, EventDown, "subj", "body", "503") {
		t.Fatal("expected first enqueue to return true")
	}
}

func TestEnqueueDedupsWithinCooldown(t *testing.T) {
	store := newFakeStore()
	d := newDispatcher(store)
	tg := newTestTarget(30)
	d.Enqueue(context.Background(), tg, EventDown, "subj", "body", "503")
	if d.Enqueue(context.Background(), tg, EventDown, "subj", "body", "503") {
		t.Fatal("expected second identical enqueue within cooldown to be suppressed")
	}
}

func TestEnqueueAfterCooldown(t *testing.T) {
	store := newFakeStore()
	d := newDispatcher(store)
	tg := newTestTarget(0) // 0 means "use default 30 min"

	tg.ID = uuid.New()
	// Manually seed state with sentAt far in the past so cooldown elapses
	past := time.Now().Add(-2 * time.Hour)
	store.SetAlertState(context.Background(), tg.ID, EventDown, past, "503")

	if !d.Enqueue(context.Background(), tg, EventDown, "subj", "body", "503") {
		t.Fatal("expected enqueue after cooldown elapsed")
	}
}

func TestEnqueueDifferentValueWithinCooldown(t *testing.T) {
	store := newFakeStore()
	d := newDispatcher(store)
	tg := newTestTarget(60)
	if !d.Enqueue(context.Background(), tg, EventDown, "subj", "503", "503") {
		t.Fatal("expected first enqueue to fire")
	}
	if !d.Enqueue(context.Background(), tg, EventDown, "subj", "504", "504") {
		t.Fatal("expected enqueue with different value within cooldown to fire (state change)")
	}
}

func TestEnqueueDifferentEventsAreIndependent(t *testing.T) {
	store := newFakeStore()
	d := newDispatcher(store)
	tg := newTestTarget(60)
	if !d.Enqueue(context.Background(), tg, EventDown, "down", "x", "v1") {
		t.Fatal("first down expected to fire")
	}
	if !d.Enqueue(context.Background(), tg, EventSSLExpiry, "ssl", "x", "v1") {
		t.Fatal("ssl-expiry on different event slot should fire even with same value")
	}
}

func TestChannelsForRoutesPerEvent(t *testing.T) {
	cfg := models.AlertConfig{
		DownSMS:        true,
		RecoveryEmail:  true,
		SSLExpirySMS:   true,
		SSLExpiryEmail: true,
	}
	cases := []struct {
		event     string
		wantSMS   bool
		wantEmail bool
	}{
		{EventDown, true, false},
		{EventRecovery, false, true},
		{EventSSLExpiry, true, true},
		{EventSlow, false, false},
		{EventContent, false, false},
		{EventDNSChange, false, false},
	}
	for _, c := range cases {
		gotSMS, gotEmail := channelsFor(cfg, c.event)
		if gotSMS != c.wantSMS || gotEmail != c.wantEmail {
			t.Errorf("event %s: got (sms=%v,email=%v), want (sms=%v,email=%v)",
				c.event, gotSMS, gotEmail, c.wantSMS, c.wantEmail)
		}
	}
}

func TestEnqueueRespectsConfigCooldown(t *testing.T) {
	store := newFakeStore()
	d := newDispatcher(store)
	tg := newTestTarget(1) // 1 minute cooldown

	if !d.Enqueue(context.Background(), tg, EventDown, "s", "b", "v") {
		t.Fatal("first enqueue should fire")
	}
	// Manually shift state back by 2 minutes so cooldown elapsed
	past := time.Now().Add(-2 * time.Minute)
	store.SetAlertState(context.Background(), tg.ID, EventDown, past, "v")

	if !d.Enqueue(context.Background(), tg, EventDown, "s", "b", "v") {
		t.Fatal("expected enqueue after 1-minute cooldown elapsed")
	}
}
