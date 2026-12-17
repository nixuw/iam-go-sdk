package iam

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/nixuw/iam-go-sdk/internal/webflow"
)

// TestSessionsWithoutIdentityAreNoSessions: a local session stored by a
// version of the SDK that knew no account types (its user has none) is
// treated as no session at all. The user signs in again; nothing of the old
// record is used, least of all as a platform administrator.
func TestSessionsWithoutIdentityAreNoSessions(t *testing.T) {
	ctx := context.Background()
	// An issuer that refuses connections: this test never talks to IAM.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	issuer := "http://" + ln.Addr().String()
	ln.Close()
	l, err := NewLogin(ctx, LoginConfig{
		Issuer: issuer, AllowInsecureIssuer: true, TolerateStartupFailure: true,
		ClientID: "app_example_portal", Credential: ClientSecret("ssk_portal_secret"),
		RedirectURL: "https://portal.example.test/callback", SessionKey: bytes.Repeat([]byte("k"), 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	m := l.sessions
	now := time.Now()
	request := func(id string) *webflow.Request {
		cookie, err := m.seal.sign(ctx, m.cookie, id)
		if err != nil {
			t.Fatal(err)
		}
		return &webflow.Request{
			Method: http.MethodGet, Path: "/api/me",
			Header: func(string) string { return "" },
			Cookie: func(name string) string {
				if name == m.cookie {
					return cookie
				}
				return ""
			},
		}
	}
	store := func(id string, user User) {
		t.Helper()
		rec := sessionRecord{User: user, AccessToken: "at", AccessExpiry: now.Add(time.Hour), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := m.put(ctx, sessionKeyPrefix+id, rec, time.Hour); err != nil {
			t.Fatal(err)
		}
	}

	// The control: a session with a valid identity is a session.
	store("valid", User{Issuer: issuer, Subject: "alice", AccountType: AccountTenant, Identity: IdentityTenantUser, TenantID: 1001})
	if user, refuse := m.Authenticate(ctx, request("valid"), "/login"); refuse != nil || user.(*User).Subject != "alice" {
		t.Fatalf("a session with a valid identity was refused: %+v", refuse)
	}

	for name, user := range map[string]User{
		"old format: no identity fields":            {Issuer: issuer, Subject: "admin", Name: "admin", PreferredUsername: "admin"},
		"tenant without account type":               {Issuer: issuer, Subject: "alice", TenantID: 1001},
		"platform admin identity, no account type":  {Issuer: issuer, Subject: "admin", Identity: IdentityPlatformAdmin},
		"tenant account without tenant":             {Issuer: issuer, Subject: "alice", AccountType: AccountTenant, Identity: IdentityTenantAdmin},
		"platform account with a tenant":            {Issuer: issuer, Subject: "admin", AccountType: AccountPlatform, Identity: IdentityPlatformAdmin, TenantID: 1001},
		"tenant account with the old default of 1":  {Issuer: issuer, Subject: "alice", AccountType: AccountTenant, Identity: IdentityTenantUser, TenantID: 1},
		"tenant account with platform admin rights": {Issuer: issuer, Subject: "alice", AccountType: AccountTenant, Identity: IdentityPlatformAdmin, TenantID: 1001},
	} {
		t.Run(name, func(t *testing.T) {
			store("old", user)
			got, refuse := m.Authenticate(ctx, request("old"), "/login")
			if got != nil || refuse == nil || refuse.Status != http.StatusUnauthorized || refuse.Err != ErrLoginRequired {
				t.Fatalf("got user %+v, response %+v; want 401 login required", got, refuse)
			}
			// The cookie is cleared and the record is gone from the store.
			if len(refuse.Cookies) != 1 || refuse.Cookies[0].Name != m.cookie || refuse.Cookies[0].MaxAge >= 0 {
				t.Fatalf("the session cookie must be cleared: %+v", refuse.Cookies)
			}
			if raw, _ := m.store.Get(ctx, sessionKeyPrefix+"old"); raw != nil {
				t.Fatal("the old session must be removed from the store")
			}
		})
	}

	// A browser navigation with such a session is sent to the login page.
	store("old", User{Issuer: issuer, Subject: "admin"})
	page := request("old")
	page.Header = func(name string) string {
		if name == "Accept" {
			return "text/html"
		}
		return ""
	}
	page.Path = "/dashboard"
	if _, refuse := m.Authenticate(ctx, page, "/login"); refuse == nil || refuse.Status != http.StatusFound || refuse.Location != "/login?return_to=%2Fdashboard" {
		t.Fatalf("page request with an old session: %+v", refuse)
	}
}
