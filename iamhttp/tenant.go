package iamhttp

import (
	"errors"
	"net/http"

	iam "github.com/nixuw/iam-go-sdk"
)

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
func BusinessTenant(r *http.Request) (iam.TenantScope, error) {
	requested := ""
	switch values := r.Header.Values(iam.HeaderBusinessTenant); len(values) {
	case 0:
	case 1:
		requested = values[0]
	default:
		return iam.TenantScope{}, iam.ErrTenantMismatch
	}
	if u := User(r); u != nil {
		return u.BusinessTenant(requested)
	}
	if id := Caller(r); id != nil {
		return id.BusinessTenant(requested)
	}
	return iam.TenantScope{}, iam.ErrInvalidIdentity
}

// ResolveTenant returns middleware that resolves the business tenant of
// every request (see BusinessTenant) and passes it on in the context, where
// TenantScope and iam.TenantScopeFromContext find it. Mount it behind
// LoginHandlers.Require or GuardMiddleware.Require.
//
// A request whose tenant cannot be resolved is answered with 409 and the
// code iam.CodeTenantContextMismatch, or with 401 when it has no user at
// all. WithErrorHandler replaces that response; the error it gets matches
// iam.ErrTenantMismatch or iam.ErrInvalidIdentity.
func ResolveTenant(opts ...Option) func(http.Handler) http.Handler {
	o := build(opts)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scope, err := BusinessTenant(r)
			switch {
			case err == nil:
				next.ServeHTTP(w, r.WithContext(iam.ContextWithTenantScope(r.Context(), scope)))
			case o.onError != nil:
				o.onError(w, r, err)
			case errors.Is(err, iam.ErrTenantMismatch):
				writeJSON(w, http.StatusConflict, iam.CodeTenantContextMismatch, "the enterprise of this page does not match the signed-in identity; reload the page")
			default:
				writeJSON(w, http.StatusUnauthorized, "invalid_token", "the request has no user identity")
			}
		})
	}
}

// TenantScope returns the business tenant of a request that passed
// ResolveTenant; ok is false when it did not. Operations that need an
// enterprise call Require on the result and answer iam.ErrTenantRequired
// with 409 and iam.CodeTenantRequired.
func TenantScope(r *http.Request) (scope iam.TenantScope, ok bool) {
	return iam.TenantScopeFromContext(r.Context())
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
func Operator(r *http.Request) (iam.Operator, error) {
	return iam.OperatorFromHeaders(r.Header)
}
