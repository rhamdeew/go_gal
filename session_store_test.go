package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The session holds the gallery AES key, so the cookie must not reveal it.
func TestSessionCookieDoesNotExposePasswordHash(t *testing.T) {
	t.Parallel()

	s := newSessionStore("test-session-key")
	secret := hashPassword("correct horse battery staple")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	session, err := s.Get(req, "gallery-session")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	session.Values["password_hash"] = secret
	if err := session.Save(req, rec); err != nil {
		t.Fatalf("save session: %v", err)
	}

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	raw := cookies[0].Value

	// securecookie base64-encodes the value, and its payload is base64 too.
	layers := []string{raw}
	if b, err := base64.URLEncoding.DecodeString(raw); err == nil {
		layers = append(layers, string(b))
		for _, part := range strings.Split(string(b), "|") {
			if p, err := base64.URLEncoding.DecodeString(part); err == nil {
				layers = append(layers, string(p))
			}
		}
	}
	for _, l := range layers {
		if strings.Contains(l, secret) {
			t.Fatal("session cookie exposes password_hash in readable form")
		}
	}

	// Round trip: the server can still read it back.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.AddCookie(cookies[0])
	session2, err := s.Get(req2, "gallery-session")
	if err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if got, _ := session2.Values["password_hash"].(string); got != secret {
		t.Fatalf("password_hash round trip failed: got %q", got)
	}

	// A store with a different key must reject the cookie.
	other := newSessionStore("another-key")
	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	req3.AddCookie(cookies[0])
	if _, err := other.Get(req3, "gallery-session"); err == nil {
		t.Fatal("cookie accepted by a store with a different key")
	}
}
