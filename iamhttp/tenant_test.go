package iamhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	iam "github.com/nixuw/iam-go-sdk"
	"github.com/nixuw/iam-go-sdk/iamhttp"
	"github.com/nixuw/iam-go-sdk/iamtest"
)

const (
	ordersAPI = "urn:example:app:orders"
	portalApp = "app_example_portal"
)

var userRule = iam.Rule{Scopes: []string{"order.read"}, Principals: []string{iam.PrincipalUser, iam.PrincipalService}}

// scopeHandler answers with the business tenant the middleware resolved.
var scopeHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	scope, ok := iamhttp.TenantScope(r)
	fromContext, _ := iam.TenantScopeFromContext(r.Context())
	if !ok || scope != fromContext {
		http.Error(w, "no tenant scope in the context", http.StatusInternalServerError)
		return
	}
	fmt.Fprintf(w, "tenant=%d all=%v", scope.TenantID, scope.All)
})

func get(h http.Handler, authorization string, tenants ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	if authorization != "" {
		req.Header.Set("Authorization", "Bearer "+authorization)
	}
	for _, t := range tenants {
		req.Header.Add(iam.HeaderBusinessTenant, t)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// Plan 5.1 at the HTTP boundary: a tenant account works in its own tenant
// and nowhere else; a platform administrator in the tenant the page names,
// or in none.
func TestResolveTenant(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	verifier, err := iam.NewVerifier(context.Background(), iam.VerifierConfig{Issuer: iss.URL(), Audience: ordersAPI, HTTPClient: iss.HTTPClient()})
	if err != nil {
		t.Fatal(err)
	}
	h := iamhttp.Guard(verifier).Require(userRule)(iamhttp.ResolveTenant()(scopeHandler))
	employee := iss.UserTokenFor(ordersAPI, portalApp, iamtest.TenantUser("user-1", 1001), "order.read")
	admin := iss.UserTokenFor(ordersAPI, portalApp, iamtest.TenantAdmin("user-2", 1001), "order.read")
	root := iss.UserTokenFor(ordersAPI, portalApp, iamtest.PlatformAdmin("root-1"), "order.read")
	service := iss.ServiceToken(ordersAPI, "svc_caller", "order.read")

	for name, tc := range map[string]struct {
		token   string
		tenants []string
		status  int
		body    string
	}{
		"employee, no header":          {employee, nil, 200, "tenant=1001 all=false"},
		"employee, own tenant":         {employee, []string{"1001"}, 200, "tenant=1001 all=false"},
		"employee, empty header":       {employee, []string{""}, 200, "tenant=1001 all=false"},
		"employee, another tenant":     {employee, []string{"1002"}, 409, iam.CodeTenantContextMismatch},
		"employee, own tenant padded":  {employee, []string{"01001"}, 409, iam.CodeTenantContextMismatch},
		"employee, two headers":        {employee, []string{"1001", "1002"}, 409, iam.CodeTenantContextMismatch},
		"employee, own tenant twice":   {employee, []string{"1001", "1001"}, 409, iam.CodeTenantContextMismatch},
		"tenant admin, another tenant": {admin, []string{"1002"}, 409, iam.CodeTenantContextMismatch},
		"platform admin, no header":    {root, nil, 200, "tenant=0 all=true"},
		"platform admin, a tenant":     {root, []string{"1002"}, 200, "tenant=1002 all=false"},
		"platform admin, tenant 1":     {root, []string{"1"}, 409, iam.CodeTenantContextMismatch},
		"platform admin, not a number": {root, []string{"all"}, 409, iam.CodeTenantContextMismatch},
		"platform admin, two tenants":  {root, []string{"1001,1002"}, 409, iam.CodeTenantContextMismatch},
		"system token":                 {service, []string{"1001"}, 401, "invalid_token"},
		"system token, no header":      {service, nil, 401, "invalid_token"},
	} {
		rec := get(h, tc.token, tc.tenants...)
		if rec.Code != tc.status {
			t.Errorf("%s: HTTP %d %s, want %d", name, rec.Code, rec.Body.String(), tc.status)
			continue
		}
		body := rec.Body.String()
		if tc.status != 200 {
			var e struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &e)
			body = e.Error
		}
		if body != tc.body {
			t.Errorf("%s: %q, want %q", name, body, tc.body)
		}
	}

	// Without any identity in front of it the middleware lets nobody pass.
	if rec := get(iamhttp.ResolveTenant()(scopeHandler), "", "1001"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no identity: HTTP %d", rec.Code)
	}
	// The application chooses its own error format.
	var seen error
	custom := iamhttp.ResolveTenant(iamhttp.WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, err error) {
		seen = err
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"code":"` + iam.CodeTenantContextMismatch + `"}`))
	}))
	rec := get(iamhttp.Guard(verifier).Require(userRule)(custom(scopeHandler)), employee, "1002")
	if rec.Code != http.StatusConflict || !errors.Is(seen, iam.ErrTenantMismatch) || rec.Body.String() != `{"code":"TENANT_CONTEXT_MISMATCH"}` {
		t.Fatalf("custom error handler: HTTP %d %s, %v", rec.Code, rec.Body.String(), seen)
	}

	// The same for a user signed in with the local session.
	signedIn := func(u *iam.User, tenant string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/orders", nil)
		if tenant != "" {
			req.Header.Set(iam.HeaderBusinessTenant, tenant)
		}
		rec := httptest.NewRecorder()
		iamhttp.ResolveTenant()(scopeHandler).ServeHTTP(rec, req.WithContext(iam.ContextWithUser(req.Context(), u)))
		return rec
	}
	staff := &iam.User{Subject: "user-1", AccountType: iam.AccountTenant, Identity: iam.IdentityTenantUser, TenantID: 1001}
	platform := &iam.User{Subject: "root-1", AccountType: iam.AccountPlatform, Identity: iam.IdentityPlatformAdmin}
	if rec := signedIn(staff, ""); rec.Body.String() != "tenant=1001 all=false" {
		t.Fatalf("signed-in employee: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := signedIn(staff, "1002"); rec.Code != http.StatusConflict {
		t.Fatalf("signed-in employee in another tenant: HTTP %d", rec.Code)
	}
	if rec := signedIn(platform, "1002"); rec.Body.String() != "tenant=1002 all=false" {
		t.Fatalf("signed-in platform administrator: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := signedIn(platform, ""); rec.Body.String() != "tenant=0 all=true" {
		t.Fatalf("signed-in platform administrator without tenant: HTTP %d %s", rec.Code, rec.Body.String())
	}
	// A user without a valid identity (which no sign-in produces) resolves
	// to nothing.
	if rec := signedIn(&iam.User{Subject: "old"}, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("user without identity: HTTP %d", rec.Code)
	}
	// "All enterprises" is no tenant for an operation that needs one.
	if _, err := (iam.TenantScope{All: true}).Require(); !errors.Is(err, iam.ErrTenantRequired) {
		t.Fatal(err)
	}
}

func TestOperatorHeaders(t *testing.T) {
	op := iam.Operator{Subject: "user-1", AccountType: iam.AccountTenant, TenantID: 1001}
	req := httptest.NewRequest(http.MethodPost, "/open/v1/runs", nil)
	op.SetHeaders(req.Header)
	got, err := iamhttp.Operator(req)
	if err != nil || got != (iam.Operator{Subject: "user-1", AccountType: iam.AccountTenant, TenantID: 1001, Mode: iam.RunModeFormal}) {
		t.Fatalf("operator: %+v, %v", got, err)
	}
	// A platform account acts only in a test.
	req.Header.Set(iam.HeaderActingAccountType, iam.AccountPlatform)
	if _, err := iamhttp.Operator(req); !errors.Is(err, iam.ErrInvalidOperator) {
		t.Fatalf("platform account, formal run: %v", err)
	}
	req.Header.Set(iam.HeaderRunMode, iam.RunModeTest)
	if got, err := iamhttp.Operator(req); err != nil || !got.IsTest() {
		t.Fatalf("platform account, test run: %+v, %v", got, err)
	}
	for name, mutate := range map[string]func(http.Header){
		"no tenant":      func(h http.Header) { h.Del(iam.HeaderBusinessTenant) },
		"tenant 1":       func(h http.Header) { h.Set(iam.HeaderBusinessTenant, "1") },
		"two tenants":    func(h http.Header) { h.Add(iam.HeaderBusinessTenant, "1002") },
		"no acting user": func(h http.Header) { h.Del(iam.HeaderActingUser) },
	} {
		r := httptest.NewRequest(http.MethodPost, "/open/v1/runs", nil)
		op.SetHeaders(r.Header)
		mutate(r.Header)
		if _, err := iamhttp.Operator(r); !errors.Is(err, iam.ErrInvalidOperator) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
