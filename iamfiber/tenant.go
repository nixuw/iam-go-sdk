package iamfiber

import (
	"errors"
	"net/http"

	"github.com/gofiber/fiber/v2"

	iam "github.com/nixuw/iam-go-sdk"
)

type scopeKey struct{}

// BusinessTenant resolves which enterprise a request works in: from the
// identity of the signed-in user (behind LoginHandlers.Require) or of the
// user a verified token acts for (behind GuardMiddleware.Require), and the
// X-Business-Tenant-Id header that the page sent.
//
// A tenant account always works in its own tenant; a header that names
// another one is iam.ErrTenantMismatch. A platform administrator works in
// the tenant the header names, or in none (TenantScope.All) without the
// header; whether that tenant exists and is enabled is for the application
// to check against its list of tenants. A request without a user is
// iam.ErrInvalidIdentity: a system token has no business tenant of its own
// (see Operator).
func BusinessTenant(c *fiber.Ctx) (iam.TenantScope, error) {
	requested := ""
	switch values := c.Request().Header.PeekAll(iam.HeaderBusinessTenant); len(values) {
	case 0:
	case 1:
		requested = string(values[0])
	default:
		return iam.TenantScope{}, iam.ErrTenantMismatch
	}
	if u := User(c); u != nil {
		return u.BusinessTenant(requested)
	}
	if id := Caller(c); id != nil {
		return id.BusinessTenant(requested)
	}
	return iam.TenantScope{}, iam.ErrInvalidIdentity
}

// ResolveTenant returns middleware that resolves the business tenant of
// every request (see BusinessTenant) and passes it on, where TenantScope
// and, on c.UserContext(), iam.TenantScopeFromContext find it. Mount it
// behind LoginHandlers.Require or GuardMiddleware.Require.
//
// A request whose tenant cannot be resolved is answered with 409 and the
// code iam.CodeTenantContextMismatch, or with 401 when it has no user at
// all. WithErrorHandler replaces that response; the error it gets matches
// iam.ErrTenantMismatch or iam.ErrInvalidIdentity.
func ResolveTenant(opts ...Option) fiber.Handler {
	o := build(opts)
	return func(c *fiber.Ctx) error {
		scope, err := BusinessTenant(c)
		switch {
		case err == nil:
			c.Locals(scopeKey{}, scope)
			c.SetUserContext(iam.ContextWithTenantScope(c.UserContext(), scope))
			return c.Next()
		case o.onError != nil:
			return o.onError(c, err)
		case errors.Is(err, iam.ErrTenantMismatch):
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":             iam.CodeTenantContextMismatch,
				"error_description": "the enterprise of this page does not match the signed-in identity; reload the page",
			})
		default:
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid_token", "error_description": "the request has no user identity"})
		}
	}
}

// TenantScope returns the business tenant of a request that passed
// ResolveTenant; ok is false when it did not. Operations that need an
// enterprise call Require on the result and answer iam.ErrTenantRequired
// with 409 and iam.CodeTenantRequired.
func TenantScope(c *fiber.Ctx) (scope iam.TenantScope, ok bool) {
	scope, ok = c.Locals(scopeKey{}).(iam.TenantScope)
	return scope, ok
}

// Operator reads the operator context that another service sent with a
// request it makes on behalf of a user: who, of which account type, in
// which tenant, formal or test (the X-Acting-User, X-Acting-Account-Type,
// X-Business-Tenant-Id and X-Run-Mode headers). An incomplete or
// contradictory context is iam.ErrInvalidOperator.
//
// Only the form is checked. The receiver still has to make sure that the
// caller (Caller) holds the permission to act for users, that the operator
// is a valid account of that tenant in its own directory mirror, that the
// tenant is the one of the resource, and that a test run comes from an
// entry point it trusts.
func Operator(c *fiber.Ctx) (iam.Operator, error) {
	h := http.Header{}
	for _, name := range []string{iam.HeaderActingUser, iam.HeaderActingAccountType, iam.HeaderBusinessTenant, iam.HeaderRunMode} {
		for _, v := range c.Request().Header.PeekAll(name) {
			h.Add(name, string(v))
		}
	}
	return iam.OperatorFromHeaders(h)
}
