package iam_test

import (
	"errors"
	"testing"

	iam "github.com/nixuw/iam-go-sdk"
	"github.com/nixuw/iam-go-sdk/iamtest"
)

var userRule = iam.Rule{Scopes: []string{"order.read"}, Principals: []string{iam.PrincipalUser, iam.PrincipalService}}

// A user-delegated token says who the user is; the Verifier passes the three
// identities on unchanged.
func TestVerifiedUserIdentity(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	v := newVerifier(t, iss)

	// UserToken: an ordinary employee of the default tenant.
	id, err := v.Verify(ctx, iss.UserToken(orders, appID, alice.Subject, "order.read"), userRule)
	if err != nil {
		t.Fatal(err)
	}
	if !id.IsUser() || !id.IsTenantUser() || id.IsTenantAdmin() || id.IsPlatformAdmin() || id.AccountType != iam.AccountTenant ||
		id.Identity != iam.IdentityTenantUser || id.TenantID != iamtest.DefaultTenantID || id.TenantName != iamtest.DefaultTenantName || id.TenantDomain != iamtest.DefaultTenantDomain {
		t.Fatalf("default user token: %+v", id)
	}

	id, err = v.Verify(ctx, iss.UserTokenFor(orders, appID, iamtest.TenantAdmin(adminSub, 1002), "order.read"), userRule)
	if err != nil || !id.IsTenantAdmin() || id.IsTenantUser() || id.IsPlatformAdmin() || id.TenantID != 1002 || id.Subject != adminSub {
		t.Fatalf("tenant administrator: %+v, %v", id, err)
	}

	id, err = v.Verify(ctx, iss.UserTokenFor(orders, appID, iamtest.PlatformAdmin(rootSub), "order.read"), userRule)
	if err != nil || !id.IsPlatformAdmin() || id.IsTenantAdmin() || id.IsTenantUser() || id.TenantID != 0 || id.TenantName != "" {
		t.Fatalf("platform administrator: %+v, %v", id, err)
	}
	if s, err := id.BusinessTenant("1002"); err != nil || s.TenantID != 1002 {
		t.Fatalf("business tenant of a platform administrator: %+v, %v", s, err)
	}

	// The same through the fields of Token.
	id, err = v.Verify(ctx, iss.AccessToken(iamtest.Token{
		Subject: adminSub, ClientID: appID, Audience: orders, Principal: "user", Scopes: []string{"order.read"},
		Identity: iam.IdentityTenantAdmin, TenantID: 1003, TenantName: "Third", TenantDomain: "third.example.test",
	}), userRule)
	if err != nil || !id.IsTenantAdmin() || id.TenantID != 1003 || id.TenantName != "Third" || id.TenantDomain != "third.example.test" {
		t.Fatalf("token fields: %+v, %v", id, err)
	}
}

// Acceptance I03 for access tokens: a user-delegated token whose identity
// claims are missing or contradictory is not a valid token. It is refused
// with 401 before the endpoint's rule is looked at, and nothing about the
// user reaches the application.
func TestVerifierRefusesInvalidIdentities(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	v := newVerifier(t, iss)
	user := func(mutate func(*iamtest.Token)) string {
		tok := iamtest.Token{Subject: alice.Subject, ClientID: appID, Audience: orders, Principal: "user", Scopes: []string{"order.read"}}
		mutate(&tok)
		return iss.AccessToken(tok)
	}
	for name, token := range map[string]string{
		"a token from before the identity claims":  user(func(k *iamtest.Token) { k.Claims = iamtest.WithoutIdentity() }),
		"through LegacyUser":                       iss.UserTokenFor(orders, appID, iamtest.LegacyUser(alice.Subject), "order.read"),
		"account type missing":                     user(func(k *iamtest.Token) { k.Claims = map[string]any{"account_type": nil} }),
		"identity missing":                         user(func(k *iamtest.Token) { k.Claims = map[string]any{"identity": nil} }),
		"unknown account type":                     user(func(k *iamtest.Token) { k.AccountType = "SERVICE" }),
		"tenant account without tenant":            user(func(k *iamtest.Token) { k.Claims = map[string]any{"tenant_id": nil} }),
		"tenant account in tenant 0":               user(func(k *iamtest.Token) { k.Claims = map[string]any{"tenant_id": 0} }),
		"tenant account in tenant 1":               user(func(k *iamtest.Token) { k.Claims = map[string]any{"tenant_id": 1} }),
		"tenant ID as a string":                    user(func(k *iamtest.Token) { k.Claims = map[string]any{"tenant_id": "1001"} }),
		"tenant account as platform administrator": user(func(k *iamtest.Token) { k.AccountType, k.Identity = iam.AccountTenant, iam.IdentityPlatformAdmin }),
		"platform account as tenant user":          user(func(k *iamtest.Token) { k.AccountType, k.Identity = iam.AccountPlatform, iam.IdentityTenantUser }),
		"platform account with a tenant":           user(func(k *iamtest.Token) { k.AccountType, k.TenantID = iam.AccountPlatform, 1001 }),
		"platform admin identity, no account type": user(func(k *iamtest.Token) {
			k.Identity = iam.IdentityPlatformAdmin
			k.Claims = map[string]any{"account_type": nil}
		}),
		"platform admin identity, nothing else": user(func(k *iamtest.Token) {
			k.Claims = map[string]any{"account_type": nil, "tenant_id": nil, "identity": iam.IdentityPlatformAdmin}
		}),
		"invalid identity and a missing permission": user(func(k *iamtest.Token) { k.Scopes = nil; k.Claims = iamtest.WithoutIdentity() }),
	} {
		t.Run(name, func(t *testing.T) {
			id, err := v.Verify(ctx, token, userRule)
			if id != nil || !errors.Is(err, iam.ErrInvalidIdentity) || !errors.Is(err, iam.ErrInvalidToken) {
				t.Fatalf("got %+v, %v; want an error matching ErrInvalidIdentity and ErrInvalidToken", id, err)
			}
			if be := bearerError(t, err); be.Status != 401 || be.Code != "invalid_token" {
				t.Fatalf("got %d %q, want 401 invalid_token", be.Status, be.Code)
			}
		})
	}
	// Other reasons for 401 are not identity errors.
	_, err := v.Verify(ctx, user(func(k *iamtest.Token) { k.Audience = billing }), userRule)
	if !errors.Is(err, iam.ErrInvalidToken) || errors.Is(err, iam.ErrInvalidIdentity) {
		t.Fatalf("wrong audience: %v", err)
	}
}

// A system token carries none of the identity claims and passes as before.
// Whatever it carries, it never becomes a platform administrator.
func TestSystemTokenHasNoIdentity(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	v := newVerifier(t, iss)
	check := func(name, token string) {
		t.Helper()
		id, err := v.Verify(ctx, token, readRule)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !id.IsService() || id.AccountType != "" || id.Identity != "" || id.TenantID != 0 || id.TenantName != "" || id.TenantDomain != "" ||
			id.IsPlatformAdmin() || id.IsTenantAdmin() || id.IsTenantUser() {
			t.Fatalf("%s: a system token must have no identity: %+v", name, id)
		}
		if _, err := id.BusinessTenant("1001"); !errors.Is(err, iam.ErrInvalidIdentity) {
			t.Fatalf("%s: a system token has no business tenant of its own: %v", name, err)
		}
	}
	check("plain system token", iss.ServiceToken(orders, svcID, "order.read"))
	// The identity fields of Token are ignored for a system token.
	check("identity fields set", iss.AccessToken(iamtest.Token{
		Subject: svcID, ClientID: svcID, Audience: orders, Principal: "service", Scopes: []string{"order.read"},
		AccountType: iam.AccountPlatform, Identity: iam.IdentityPlatformAdmin,
	}))
	// Even a system token that does carry the claims gains nothing.
	check("claims of a platform administrator", iss.AccessToken(iamtest.Token{
		Subject: svcID, ClientID: svcID, Audience: orders, Principal: "service", Scopes: []string{"order.read"},
		Claims: map[string]any{"account_type": iam.AccountPlatform, "identity": iam.IdentityPlatformAdmin},
	}))
	check("claims of a tenant administrator", iss.AccessToken(iamtest.Token{
		Subject: svcID, ClientID: svcID, Audience: orders, Principal: "service", Scopes: []string{"order.read"},
		Claims: map[string]any{"account_type": iam.AccountTenant, "identity": iam.IdentityTenantAdmin, "tenant_id": 1001},
	}))
	// A token without principal type is no user either: it is refused by
	// the rule, and its claims are never read.
	_, err := v.Verify(ctx, iss.AccessToken(iamtest.Token{
		Subject: rootSub, ClientID: appID, Audience: orders, Scopes: []string{"order.read"},
		Claims: map[string]any{"principal_type": nil, "account_type": iam.AccountPlatform, "identity": iam.IdentityPlatformAdmin},
	}), readRule)
	if !errors.Is(err, iam.ErrInsufficientScope) {
		t.Fatalf("token without principal type: %v", err)
	}
}
