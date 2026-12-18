package iamfiber

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"

	iam "github.com/nixuw/iam-go-sdk"
	"github.com/nixuw/iam-go-sdk/iamtest"
)

const (
	ordersAPI = "urn:example:app:orders"
	portalApp = "app_example_portal"
)

func scopeHandler(c *fiber.Ctx) error {
	scope, ok := TenantScope(c)
	fromContext, _ := iam.TenantScopeFromContext(c.UserContext())
	if !ok || scope != fromContext {
		return c.Status(fiber.StatusInternalServerError).SendString("no tenant scope in the context")
	}
	return c.SendString(fmt.Sprintf("tenant=%d all=%v", scope.TenantID, scope.All))
}

func do(t *testing.T, app *fiber.App, path, authorization string, header http.Header) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for name, values := range header {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	if authorization != "" {
		req.Header.Set("Authorization", "Bearer "+authorization)
	}
	res, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

func tenantHeader(values ...string) http.Header {
	h := http.Header{}
	for _, v := range values {
		h.Add(iam.HeaderBusinessTenant, v)
	}
	return h
}

func TestResolveTenant(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	verifier, err := iam.NewVerifier(context.Background(), iam.VerifierConfig{Issuer: iss.URL(), Audience: ordersAPI, HTTPClient: iss.HTTPClient()})
	if err != nil {
		t.Fatal(err)
	}
	rule := iam.Rule{Scopes: []string{"order.read"}, Principals: []string{iam.PrincipalUser, iam.PrincipalService}}
	var seen error
	app := fiber.New()
	app.Get("/orders", Guard(verifier).Require(rule), ResolveTenant(), scopeHandler)
	app.Get("/custom", Guard(verifier).Require(rule), ResolveTenant(WithErrorHandler(func(c *fiber.Ctx, err error) error {
		seen = err
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"code": iam.CodeTenantContextMismatch})
	})), scopeHandler)
	app.Get("/open", ResolveTenant(), scopeHandler)
	// A user signed in with the local session, as LoginHandlers.Require
	// leaves it behind.
	session := func(u *iam.User) fiber.Handler {
		return func(c *fiber.Ctx) error {
			c.Locals(userKey{}, u)
			return c.Next()
		}
	}
	app.Get("/staff", session(&iam.User{Subject: "user-1", AccountType: iam.AccountTenant, Identity: iam.IdentityTenantUser, TenantID: 1001}), ResolveTenant(), scopeHandler)
	app.Get("/root", session(&iam.User{Subject: "root-1", AccountType: iam.AccountPlatform, Identity: iam.IdentityPlatformAdmin}), ResolveTenant(), scopeHandler)

	employee := iss.UserTokenFor(ordersAPI, portalApp, iamtest.TenantUser("user-1", 1001), "order.read")
	root := iss.UserTokenFor(ordersAPI, portalApp, iamtest.PlatformAdmin("root-1"), "order.read")
	service := iss.ServiceToken(ordersAPI, "svc_caller", "order.read")
	for name, tc := range map[string]struct {
		path, token string
		tenants     []string
		status      int
		body        string
	}{
		"employee, no header":          {"/orders", employee, nil, 200, "tenant=1001 all=false"},
		"employee, own tenant":         {"/orders", employee, []string{"1001"}, 200, "tenant=1001 all=false"},
		"employee, another tenant":     {"/orders", employee, []string{"1002"}, 409, iam.CodeTenantContextMismatch},
		"employee, two headers":        {"/orders", employee, []string{"1001", "1002"}, 409, iam.CodeTenantContextMismatch},
		"platform admin, no header":    {"/orders", root, nil, 200, "tenant=0 all=true"},
		"platform admin, a tenant":     {"/orders", root, []string{"1002"}, 200, "tenant=1002 all=false"},
		"platform admin, tenant 0":     {"/orders", root, []string{"0"}, 409, iam.CodeTenantContextMismatch},
		"system token":                 {"/orders", service, []string{"1001"}, 401, "invalid_token"},
		"no identity":                  {"/open", "", []string{"1001"}, 401, "invalid_token"},
		"session, employee":            {"/staff", "", nil, 200, "tenant=1001 all=false"},
		"session, employee elsewhere":  {"/staff", "", []string{"1002"}, 409, iam.CodeTenantContextMismatch},
		"session, platform admin":      {"/root", "", []string{"1002"}, 200, "tenant=1002 all=false"},
		"session, platform admin, all": {"/root", "", nil, 200, "tenant=0 all=true"},
	} {
		status, body := do(t, app, tc.path, tc.token, tenantHeader(tc.tenants...))
		if status != 200 {
			var e struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal([]byte(body), &e)
			body = e.Error
		}
		if status != tc.status || body != tc.body {
			t.Errorf("%s: HTTP %d %q, want %d %q", name, status, body, tc.status, tc.body)
		}
	}
	if status, body := do(t, app, "/custom", employee, tenantHeader("1002")); status != 409 || body != `{"code":"TENANT_CONTEXT_MISMATCH"}` || !errors.Is(seen, iam.ErrTenantMismatch) {
		t.Fatalf("custom error handler: HTTP %d %s, %v", status, body, seen)
	}
}

func TestOperatorHeaders(t *testing.T) {
	app := fiber.New()
	app.Get("/runs", func(c *fiber.Ctx) error {
		op, err := Operator(c)
		if err != nil {
			if !errors.Is(err, iam.ErrInvalidOperator) {
				return c.Status(fiber.StatusInternalServerError).SendString(err.Error())
			}
			return c.Status(fiber.StatusBadRequest).SendString("invalid operator")
		}
		return c.SendString(fmt.Sprintf("%s %s %d %s", op.Subject, op.AccountType, op.TenantID, op.Mode))
	})
	headers := func(op iam.Operator) http.Header {
		h := http.Header{}
		op.SetHeaders(h)
		return h
	}
	employee := iam.Operator{Subject: "user-1", AccountType: iam.AccountTenant, TenantID: 1001}
	if status, body := do(t, app, "/runs", "", headers(employee)); status != 200 || body != "user-1 TENANT 1001 formal" {
		t.Fatalf("employee: HTTP %d %s", status, body)
	}
	tester := iam.Operator{Subject: "root-1", AccountType: iam.AccountPlatform, TenantID: 1002, Mode: iam.RunModeTest}
	if status, body := do(t, app, "/runs", "", headers(tester)); status != 200 || body != "root-1 PLATFORM 1002 test" {
		t.Fatalf("platform administrator testing: HTTP %d %s", status, body)
	}
	for name, mutate := range map[string]func(http.Header){
		"nothing":                  func(h http.Header) { clear(h) },
		"no tenant":                func(h http.Header) { h.Del(iam.HeaderBusinessTenant) },
		"tenant 1":                 func(h http.Header) { h.Set(iam.HeaderBusinessTenant, "1") },
		"two tenants":              func(h http.Header) { h.Add(iam.HeaderBusinessTenant, "1002") },
		"two acting users":         func(h http.Header) { h.Add(iam.HeaderActingUser, "user-2") },
		"platform account, formal": func(h http.Header) { h.Set(iam.HeaderActingAccountType, iam.AccountPlatform) },
	} {
		h := headers(employee)
		mutate(h)
		if status, body := do(t, app, "/runs", "", h); status != fiber.StatusBadRequest {
			t.Errorf("%s: HTTP %d %s", name, status, body)
		}
	}
}
