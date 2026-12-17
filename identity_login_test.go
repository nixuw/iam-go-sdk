package iam_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	iam "github.com/nixuw/iam-go-sdk"
	"github.com/nixuw/iam-go-sdk/iamtest"
	"github.com/nixuw/iam-go-sdk/internal/hooks"
	"github.com/nixuw/iam-go-sdk/internal/webflow"
)

const (
	rootSub  = "5f0d1a2b-platform-root"
	adminSub = "7c1e9d44-tenant-admin"
)

// The three identities reach the application as IAM issued them.
func TestSignInIdentities(t *testing.T) {
	iss := loginIssuer(t)
	l := newLogin(t, iss)

	// A user for whom the test says nothing is an ordinary employee of the
	// default tenant.
	result, err := signIn(t, iss, l, iam.AuthOptions{})
	if err != nil {
		t.Fatal(err)
	}
	u := result.User
	if u.AccountType != iam.AccountTenant || u.Identity != iam.IdentityTenantUser || u.TenantID != iamtest.DefaultTenantID ||
		u.TenantName != iamtest.DefaultTenantName || u.TenantDomain != iamtest.DefaultTenantDomain {
		t.Fatalf("default identity: %+v", u)
	}
	if !u.IsTenantUser() || u.IsTenantAdmin() || u.IsPlatformAdmin() {
		t.Fatalf("an employee is only an employee: %+v", u)
	}

	admin := iamtest.TenantAdmin(adminSub, 1002)
	admin.TenantName, admin.TenantDomain = "Second Tenant", "second.example.test"
	iss.SignIn(admin)
	if result, err = signIn(t, iss, l, iam.AuthOptions{}); err != nil {
		t.Fatal(err)
	}
	u = result.User
	if !u.IsTenantAdmin() || u.IsTenantUser() || u.IsPlatformAdmin() || u.TenantID != 1002 || u.TenantName != "Second Tenant" || u.TenantDomain != "second.example.test" {
		t.Fatalf("tenant administrator: %+v", u)
	}

	iss.SignIn(iamtest.PlatformAdmin(rootSub))
	if result, err = signIn(t, iss, l, iam.AuthOptions{}); err != nil {
		t.Fatal(err)
	}
	u = result.User
	if !u.IsPlatformAdmin() || u.IsTenantAdmin() || u.IsTenantUser() || u.TenantID != 0 || u.TenantName != "" || u.TenantDomain != "" {
		t.Fatalf("platform administrator: %+v", u)
	}
	// A platform administrator belongs to no tenant and enters one per request.
	if s, err := u.BusinessTenant(""); err != nil || !s.All {
		t.Fatalf("platform administrator, no tenant entered: %+v, %v", s, err)
	}
	if s, err := u.BusinessTenant("1002"); err != nil || s.TenantID != 1002 || s.All {
		t.Fatalf("platform administrator in tenant 1002: %+v, %v", s, err)
	}
}

// Acceptance I03 and release condition 7.3-1: an ID token whose identity
// claims are missing or contradictory signs nobody in. In particular a token
// from before the claims existed, and a missing tenant, never produce a
// platform administrator.
func TestSignInRefusesInvalidIdentities(t *testing.T) {
	iss := loginIssuer(t)
	l := newLogin(t, iss)
	for name, user := range map[string]iamtest.User{
		"a token from before the identity claims":   iamtest.LegacyUser(alice.Subject),
		"account type missing":                      {Subject: alice.Subject, Claims: map[string]any{"account_type": nil}},
		"identity missing":                          {Subject: alice.Subject, Claims: map[string]any{"identity": nil}},
		"unknown account type":                      {Subject: alice.Subject, Claims: map[string]any{"account_type": "ADMIN"}},
		"unknown identity":                          {Subject: alice.Subject, Claims: map[string]any{"identity": "SUPER_ADMIN"}},
		"tenant account without tenant":             {Subject: alice.Subject, Claims: map[string]any{"tenant_id": nil}},
		"tenant administrator without tenant":       {Subject: alice.Subject, Identity: iam.IdentityTenantAdmin, Claims: map[string]any{"tenant_id": nil}},
		"tenant account in tenant 0":                {Subject: alice.Subject, Claims: map[string]any{"tenant_id": 0}},
		"tenant account in tenant 1":                {Subject: alice.Subject, Claims: map[string]any{"tenant_id": 1}},
		"tenant ID as a string":                     {Subject: alice.Subject, Claims: map[string]any{"tenant_id": "1001"}},
		"tenant ID with a fraction":                 {Subject: alice.Subject, Claims: map[string]any{"tenant_id": 1001.5}},
		"negative tenant ID":                        {Subject: alice.Subject, Claims: map[string]any{"tenant_id": -1001}},
		"tenant account as platform administrator":  {Subject: alice.Subject, AccountType: iam.AccountTenant, Identity: iam.IdentityPlatformAdmin},
		"platform account as tenant administrator":  {Subject: rootSub, AccountType: iam.AccountPlatform, Identity: iam.IdentityTenantAdmin},
		"platform account with a tenant":            {Subject: rootSub, AccountType: iam.AccountPlatform, TenantID: 1001},
		"platform account with tenant 0":            {Subject: rootSub, AccountType: iam.AccountPlatform, Claims: map[string]any{"tenant_id": 0}},
		"platform account with a tenant name only":  {Subject: rootSub, AccountType: iam.AccountPlatform, TenantName: "Example Tenant"},
		"platform admin identity, no account type":  {Subject: rootSub, Identity: iam.IdentityPlatformAdmin, Claims: map[string]any{"account_type": nil}},
		"platform admin identity on tenant account": {Subject: rootSub, AccountType: iam.AccountTenant, Identity: iam.IdentityPlatformAdmin, TenantID: 1001},
	} {
		t.Run(name, func(t *testing.T) {
			iss.SignIn(user)
			result, err := signIn(t, iss, l, iam.AuthOptions{})
			if result != nil || !errors.Is(err, iam.ErrInvalidIdentity) || !errors.Is(err, iam.ErrInvalidToken) {
				t.Fatalf("the sign-in must fail with ErrInvalidIdentity, got %+v, %v", result, err)
			}
		})
	}
	// A JSON null stands for "no tenant", which is what a platform account has.
	iss.SignIn(iamtest.User{Subject: rootSub, AccountType: iam.AccountPlatform, Claims: map[string]any{"tenant_id": nilJSON{}}})
	if result, err := signIn(t, iss, l, iam.AuthOptions{}); err != nil || !result.User.IsPlatformAdmin() {
		t.Fatalf("platform account with tenant_id null: %v", err)
	}
	// And for a tenant account "no tenant" is refused, null or absent.
	iss.SignIn(iamtest.User{Subject: alice.Subject, Claims: map[string]any{"tenant_id": nilJSON{}}})
	if _, err := signIn(t, iss, l, iam.AuthOptions{}); !errors.Is(err, iam.ErrInvalidIdentity) {
		t.Fatalf("tenant account with tenant_id null: %v", err)
	}
}

// nilJSON marshals as the JSON value null (a nil override would remove the
// claim instead).
type nilJSON struct{}

func (nilJSON) MarshalJSON() ([]byte, error) { return []byte("null"), nil }

// UserInfo carries the same claims and is held to the same rules.
func TestUserInfoIdentity(t *testing.T) {
	iss := loginIssuer(t)
	admin := iamtest.TenantAdmin(adminSub, 1002)
	iss.SignIn(admin)
	l := newLogin(t, iss, func(c *iam.LoginConfig) { c.FetchUserInfo = true })
	result, err := signIn(t, iss, l, iam.AuthOptions{})
	if err != nil || !result.User.IsTenantAdmin() || result.User.TenantID != 1002 {
		t.Fatalf("sign-in with UserInfo: %v", err)
	}
	info, err := l.UserInfo(ctx, result.Tokens.AccessToken, adminSub)
	if err != nil || !info.IsTenantAdmin() || info.TenantID != 1002 || info.TenantDomain != "t1002.example.test" {
		t.Fatalf("UserInfo: %+v, %v", info, err)
	}

	// The administrator is dismissed and the tenant renamed: UserInfo has
	// the latest state, and a sign-in that reads UserInfo takes it over.
	dismissed := iamtest.TenantUser(adminSub, 1002)
	dismissed.TenantName = "Renamed Tenant"
	iss.UpdateUser(dismissed)
	if info, err = l.UserInfo(ctx, result.Tokens.AccessToken, adminSub); err != nil || info.IsTenantAdmin() || !info.IsTenantUser() || info.TenantName != "Renamed Tenant" {
		t.Fatalf("UserInfo after the dismissal: %+v, %v", info, err)
	}
	iss.OnIDToken(func(c map[string]any, _ func(h, c map[string]any) string) string {
		c["identity"], c["tenant_name"] = iam.IdentityTenantAdmin, "Tenant 1002" // the ID token is a moment older
		return ""
	})
	if result, err = signIn(t, iss, l, iam.AuthOptions{}); err != nil || result.User.IsTenantAdmin() || result.User.TenantName != "Renamed Tenant" {
		t.Fatalf("UserInfo must win over the ID token for the identity within the tenant: %+v, %v", result, err)
	}

	// UserInfo that disagrees with the ID token about the account type or
	// the tenant is not an update, it is a contradiction.
	for name, claims := range map[string]map[string]any{
		"another tenant":       {"tenant_id": 1003},
		"another account type": {"account_type": iam.AccountPlatform, "identity": iam.IdentityPlatformAdmin, "tenant_id": nil, "tenant_name": nil, "tenant_domain": nil},
	} {
		iss.OnIDToken(func(c map[string]any, _ func(h, c map[string]any) string) string {
			for k, v := range claims {
				if v == nil {
					delete(c, k)
				} else {
					c[k] = v
				}
			}
			return ""
		})
		if result, err := signIn(t, iss, l, iam.AuthOptions{}); result != nil || !errors.Is(err, iam.ErrInvalidIdentity) {
			t.Fatalf("%s in the ID token than in UserInfo: %+v, %v", name, result, err)
		}
	}
	iss.OnIDToken(nil)

	// UserInfo without the claims (an IAM from before them) gives no user.
	iss.SignIn(iamtest.User{Subject: alice.Subject})
	plain := newLogin(t, iss)
	result, err = signIn(t, iss, plain, iam.AuthOptions{})
	if err != nil {
		t.Fatal(err)
	}
	iss.UpdateUser(iamtest.LegacyUser(alice.Subject))
	if info, err := plain.UserInfo(ctx, result.Tokens.AccessToken, alice.Subject); info != nil || !errors.Is(err, iam.ErrInvalidIdentity) {
		t.Fatalf("UserInfo without identity claims: %+v, %v", info, err)
	}
	iss.UpdateUser(iamtest.User{Subject: alice.Subject, AccountType: iam.AccountPlatform, TenantID: 1001})
	if info, err := plain.UserInfo(ctx, result.Tokens.AccessToken, alice.Subject); info != nil || !errors.Is(err, iam.ErrInvalidIdentity) {
		t.Fatalf("UserInfo with a contradiction: %+v, %v", info, err)
	}
}

// A refreshed ID token is checked like the first one.
func TestRefreshIdentity(t *testing.T) {
	iss := loginIssuer(t)
	iss.SignIn(iamtest.TenantAdmin(adminSub, 1002))
	l := newLogin(t, iss)
	result, err := signIn(t, iss, l, iam.AuthOptions{})
	if err != nil || !result.User.IsTenantAdmin() {
		t.Fatal(err)
	}
	// Dismissed as administrator in IAM: the refresh says so.
	iss.UpdateUser(iamtest.TenantUser(adminSub, 1002))
	refreshed, err := l.Refresh(ctx, result.Tokens.RefreshToken)
	if err != nil || refreshed.User == nil || refreshed.User.IsTenantAdmin() || !refreshed.User.IsTenantUser() || refreshed.User.TenantID != 1002 {
		t.Fatalf("refresh after the dismissal: %+v, %v", refreshed, err)
	}
	// IAM answers the next refresh with an ID token without identity claims.
	iss.UpdateUser(iamtest.LegacyUser(adminSub))
	if next, err := l.Refresh(ctx, refreshed.Tokens.RefreshToken); next != nil || !errors.Is(err, iam.ErrInvalidIdentity) {
		t.Fatalf("refresh with an ID token without identity claims: %+v, %v", next, err)
	}
}

// The built-in session follows the identity through refreshes and ends when
// IAM stops vouching for a valid one.
func TestSessionFollowsIdentity(t *testing.T) {
	iss := loginIssuer(t)
	iss.SetTokenLifetime(time.Minute)
	clock := newClock()
	iss.SetClock(clock.Now)
	admin := iamtest.TenantAdmin(adminSub, 1002)
	iss.SignIn(admin)
	l := newLogin(t, iss, func(c *iam.LoginConfig) { c.SessionKey = bytes.Repeat([]byte("k"), 32) })
	hooks.SetClock(l, clock.Now)
	engine := webflow.Engine(l)
	jar := cookies{}
	webSignIn(t, iss, engine, jar)

	who := func() *iam.User {
		t.Helper()
		user, refuse := engine.Authenticate(ctx, jar.request("GET", "/api/me", ""), "/login")
		if refuse != nil {
			jar.apply(refuse)
			return nil
		}
		return user.(*iam.User)
	}
	if u := who(); u == nil || !u.IsTenantAdmin() || u.TenantID != 1002 || u.TenantDomain != "t1002.example.test" {
		t.Fatalf("session after sign-in: %+v", u)
	}

	// Dismissed in IAM and the tenant renamed; visible at the next refresh.
	dismissed := iamtest.TenantUser(adminSub, 1002)
	dismissed.TenantName = "Renamed Tenant"
	iss.UpdateUser(dismissed)
	if u := who(); u == nil || !u.IsTenantAdmin() {
		t.Fatalf("before the access token expires the session is unchanged: %+v", u)
	}
	clock.Advance(2 * time.Minute)
	if u := who(); u == nil || u.IsTenantAdmin() || !u.IsTenantUser() || u.TenantName != "Renamed Tenant" || u.TenantID != 1002 {
		t.Fatalf("session after the refresh: %+v", u)
	}

	// IAM now names another tenant for the same subject: that is not the
	// account this session was created for.
	iss.UpdateUser(iamtest.TenantUser(adminSub, 1003))
	clock.Advance(2 * time.Minute)
	if u := who(); u != nil {
		t.Fatalf("a refresh that names another tenant must end the session, got %+v", u)
	}
	if u := who(); u != nil {
		t.Fatalf("the session must stay ended: %+v", u)
	}

	// The same when the refreshed ID token has no valid identity at all.
	iss.SignIn(admin)
	jar = cookies{}
	webSignIn(t, iss, engine, jar)
	if u := who(); u == nil || !u.IsTenantAdmin() {
		t.Fatalf("second session: %+v", u)
	}
	iss.UpdateUser(iamtest.LegacyUser(adminSub))
	clock.Advance(2 * time.Minute)
	if u := who(); u != nil {
		t.Fatalf("a refresh without identity claims must end the session, got %+v", u)
	}
}
