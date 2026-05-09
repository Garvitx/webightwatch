package auth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/webightwatch/webightwatch/internal/db"
	"github.com/webightwatch/webightwatch/internal/models"
)

const (
	SessionCookieName = "ww_session"
	SessionTTL        = 14 * 24 * time.Hour
)

type Manager struct {
	DB     *db.DB
	Secure bool
}

func NewManager(database *db.DB, secure bool) *Manager {
	return &Manager{DB: database, Secure: secure}
}

func (m *Manager) Login(ctx context.Context, w http.ResponseWriter, userID uuid.UUID) error {
	tok, err := GenerateToken(32)
	if err != nil {
		return err
	}
	exp := time.Now().Add(SessionTTL)
	if err := m.DB.CreateSession(ctx, tok, userID, exp); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    tok,
		Path:     "/",
		Expires:  exp,
		HttpOnly: true,
		Secure:   m.Secure,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (m *Manager) Logout(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(SessionCookieName)
	if err == nil {
		_ = m.DB.DeleteSession(ctx, c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   m.Secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (m *Manager) CurrentUser(ctx context.Context, r *http.Request) (*models.User, error) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil {
		return nil, errors.New("no session cookie")
	}
	uid, exp, err := m.DB.GetSession(ctx, c.Value)
	if err != nil {
		return nil, err
	}
	if time.Now().After(exp) {
		_ = m.DB.DeleteSession(ctx, c.Value)
		return nil, errors.New("expired")
	}
	return m.DB.GetUserByID(ctx, uid)
}
