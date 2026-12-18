package iam

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
)

// Account types: the account_type claim. IAM keeps two kinds of accounts
// apart. A platform account belongs to no tenant; a tenant account belongs
// to exactly one.
const (
	// AccountPlatform is an account of the platform itself.
	AccountPlatform = "PLATFORM"
	// AccountTenant is an account of one tenant (an enterprise).
	AccountTenant = "TENANT"
)

// Identities: the identity claim. Only IAM assigns them; an application
// never raises an identity on its own.
const (
	// IdentityPlatformAdmin is the identity of every platform account.
	IdentityPlatformAdmin = "PLATFORM_ADMIN"
	// IdentityTenantAdmin is a tenant account appointed administrator of its
	// tenant.
	IdentityTenantAdmin = "TENANT_ADMIN"
	// IdentityTenantUser is an ordinary employee of a tenant.
	IdentityTenantUser = "TENANT_USER"
)

// Headers that carry the business tenant and, when a service acts for a
// user, the operator of a request.
const (
	// HeaderBusinessTenant names the tenant a request works in, in decimal.
	HeaderBusinessTenant = "X-Business-Tenant-Id"
	// HeaderActingUser is the IAM account ID of the user a service acts for.
	HeaderActingUser = "X-Acting-User"
	// HeaderActingAccountType is that user's account type: PLATFORM or TENANT.
	HeaderActingAccountType = "X-Acting-Account-Type"
	// HeaderRunMode is the run mode: formal or test.
	HeaderRunMode = "X-Run-Mode"
)

// Run modes of a session or run started for a user.
const (
	// RunModeFormal is regular business use by an employee of the tenant.
	RunModeFormal = "formal"
	// RunModeTest is a scene test started from a trusted management entry.
	RunModeTest = "test"
)

// The error codes that every system answers with, together with HTTP 409,
// when the business tenant of a browser request cannot be used. The format
// of the response body is each system's own; the codes are the same
// everywhere so that the pages can react the same way.
const (
	// CodeTenantContextMismatch answers ErrTenantMismatch, and a platform
	// administrator naming a tenant that does not exist or is disabled:
	// the enterprise the page shows is not one this sign-in can work in,
	// and the page should be reloaded.
	CodeTenantContextMismatch = "TENANT_CONTEXT_MISMATCH"
	// CodeTenantRequired answers ErrTenantRequired: the operation needs an
	// enterprise, and the platform administrator has not entered one.
	CodeTenantRequired = "TENANT_REQUIRED"
)

// ValidateIdentity checks that an account type, an identity and a tenant ID
// form one of the combinations IAM issues:
//
//	PLATFORM  PLATFORM_ADMIN                no tenant (tenantID 0)
//	TENANT    TENANT_ADMIN or TENANT_USER   tenantID greater than 1
//
// Anything else is refused with an error matching ErrInvalidIdentity: a
// missing or unknown account type, an identity that does not belong to the
// account type, a tenant account without a tenant, a platform account with
// one. Nothing is ever repaired, lowered or raised: in particular a missing
// tenant never turns an account into a platform administrator.
//
// The SDK applies this to every ID token, UserInfo response and
// user-delegated access token; applications use it for identities that
// reach them another way.
func ValidateIdentity(accountType, identity string, tenantID int64) error {
	switch accountType {
	case AccountPlatform:
		if identity != IdentityPlatformAdmin {
			return invalidIdentity("the identity does not belong to a platform account")
		}
		if tenantID != 0 {
			return invalidIdentity("a platform account must not carry a tenant")
		}
	case AccountTenant:
		if identity != IdentityTenantAdmin && identity != IdentityTenantUser {
			return invalidIdentity("the identity does not belong to a tenant account")
		}
		if tenantID <= 1 {
			return invalidIdentity("a tenant account must carry a tenant ID greater than 1")
		}
	case "":
		return invalidIdentity("the account type is missing")
	default:
		return invalidIdentity("the account type is neither PLATFORM nor TENANT")
	}
	return nil
}

func invalidIdentity(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidIdentity, reason)
}

// ParseTenantID parses a tenant ID as it travels in HTTP headers, gRPC
// metadata and string columns: decimal digits only, no sign, no leading
// zero, no surrounding space, and greater than 1 (IAM never assigns 0 or 1).
// Anything else is an error matching ErrInvalidTenantID.
func ParseTenantID(s string) (int64, error) {
	if s == "" || len(s) > 19 || s[0] == '0' {
		return 0, ErrInvalidTenantID
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrInvalidTenantID
		}
	}
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 1 {
		return 0, ErrInvalidTenantID
	}
	return id, nil
}

// FormatTenantID renders a tenant ID the way ParseTenantID reads it. An ID
// that is not a tenant ID (1 or less) gives the empty string, so that "no
// tenant" is never written as "0".
func FormatTenantID(id int64) string {
	if id <= 1 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

// TenantScope is the business tenant of one request: the tenant whose data
// the request reads and writes. It is decided on the server for every
// request and is not the same as the tenant the account belongs to: a
// platform administrator belongs to no tenant and works in the one they
// entered.
type TenantScope struct {
	// TenantID is the business tenant; 0 when All is set.
	TenantID int64
	// All is set for a platform administrator who has not entered a tenant
	// ("all enterprises"): cross-tenant management only.
	All bool
}

// ResolveBusinessTenant decides the business tenant of a request from the
// verified identity of the signed-in account and the tenant the browser
// asked for with the X-Business-Tenant-Id header (requested; empty when the
// header is absent).
//
//   - A tenant account always works in its own tenant. requested must be
//     empty or name that tenant; anything else is ErrTenantMismatch.
//   - A platform account without requested works across all tenants (All).
//     With a well-formed tenant ID it works in that tenant; whether the
//     tenant exists and is enabled is for the caller to check against its
//     own list of tenants. A malformed value is ErrTenantMismatch.
//
// An account type and home tenant that ValidateIdentity would refuse give an
// error matching ErrInvalidIdentity.
func ResolveBusinessTenant(accountType string, homeTenantID int64, requested string) (TenantScope, error) {
	switch accountType {
	case AccountTenant:
		if homeTenantID <= 1 {
			return TenantScope{}, invalidIdentity("a tenant account must carry a tenant ID greater than 1")
		}
		if requested != "" && requested != FormatTenantID(homeTenantID) {
			return TenantScope{}, ErrTenantMismatch
		}
		return TenantScope{TenantID: homeTenantID}, nil
	case AccountPlatform:
		if homeTenantID != 0 {
			return TenantScope{}, invalidIdentity("a platform account must not carry a tenant")
		}
		if requested == "" {
			return TenantScope{All: true}, nil
		}
		id, err := ParseTenantID(requested)
		if err != nil {
			return TenantScope{}, ErrTenantMismatch
		}
		return TenantScope{TenantID: id}, nil
	case "":
		return TenantScope{}, invalidIdentity("the account type is missing")
	default:
		return TenantScope{}, invalidIdentity("the account type is neither PLATFORM nor TENANT")
	}
}

// Require returns the business tenant for an operation that needs one, such
// as creating an asset of an enterprise or starting a test. It is
// ErrTenantRequired for a platform administrator who has not entered a
// tenant, and for the zero TenantScope.
func (s TenantScope) Require() (int64, error) {
	if s.All || s.TenantID <= 1 {
		return 0, ErrTenantRequired
	}
	return s.TenantID, nil
}

// Operator is the operator context of a call that a service makes for a
// user: who is acting, in which tenant, and whether it is a test. It travels
// next to the system token of the calling service, never instead of it.
type Operator struct {
	// Subject is the IAM account ID of the acting user.
	Subject string
	// AccountType is PLATFORM or TENANT.
	AccountType string
	// TenantID is the business tenant, greater than 1.
	TenantID int64
	// Mode is formal or test; the empty string means formal.
	Mode string
}

// IsTest reports whether the operator context is that of a test run.
func (o Operator) IsTest() bool { return o.Mode == RunModeTest }

// Validate checks the form of an operator context: a subject, a known
// account type, a business tenant greater than 1 and a known run mode. A
// platform account with the formal mode is refused as well: platform
// accounts take no part in regular business runs, only in tests. The error
// matches ErrInvalidOperator.
func (o Operator) Validate() error {
	if o.Subject == "" || len(o.Subject) > maxSubjectBytes {
		return invalidOperator("the acting user is missing or too long")
	}
	for i := 0; i < len(o.Subject); i++ {
		if c := o.Subject[i]; c <= ' ' || c >= 0x7f || c == ',' {
			return invalidOperator("the acting user is not a valid account ID")
		}
	}
	if o.AccountType != AccountPlatform && o.AccountType != AccountTenant {
		return invalidOperator("the account type is neither PLATFORM nor TENANT")
	}
	if o.TenantID <= 1 {
		return invalidOperator("the business tenant is missing")
	}
	switch o.Mode {
	case RunModeTest:
	case "", RunModeFormal:
		if o.AccountType == AccountPlatform {
			return invalidOperator("a platform account cannot be the operator of a formal run")
		}
	default:
		return invalidOperator("the run mode is neither formal nor test")
	}
	return nil
}

const maxSubjectBytes = 128

func invalidOperator(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidOperator, reason)
}

// SetHeaders writes the operator context to the headers of an outbound
// request: X-Acting-User, X-Acting-Account-Type, X-Business-Tenant-Id and
// X-Run-Mode (an empty mode is written as formal). A part that has no valid
// value is removed from h instead, so that the receiver refuses the request
// rather than reading a leftover.
func (o Operator) SetHeaders(h http.Header) {
	mode := o.Mode
	if mode == "" {
		mode = RunModeFormal
	}
	for name, value := range map[string]string{
		HeaderActingUser: o.Subject, HeaderActingAccountType: o.AccountType,
		HeaderBusinessTenant: FormatTenantID(o.TenantID), HeaderRunMode: mode,
	} {
		if value == "" {
			h.Del(name)
		} else {
			h.Set(name, value)
		}
	}
}

// OperatorFromHeaders reads the operator context that SetHeaders wrote. A
// missing X-Run-Mode means formal. The result has passed Validate; a header
// that is missing, malformed or sent more than once gives an error matching
// ErrInvalidOperator.
//
// This is a check of form only. The receiver still has to establish, by its
// own means, that the caller holds the permission to act for users, that
// the operator is a valid account in its directory mirror (or a platform
// account in a test it can trace to a trusted entry), and that the tenant
// is the one the target resource belongs to.
func OperatorFromHeaders(h http.Header) (Operator, error) {
	var o Operator
	var err error
	if o.Subject, err = singleHeader(h, HeaderActingUser); err != nil {
		return Operator{}, err
	}
	if o.AccountType, err = singleHeader(h, HeaderActingAccountType); err != nil {
		return Operator{}, err
	}
	tenant, err := singleHeader(h, HeaderBusinessTenant)
	if err != nil {
		return Operator{}, err
	}
	if o.Mode, err = singleHeader(h, HeaderRunMode); err != nil {
		return Operator{}, err
	}
	if o.Mode == "" {
		o.Mode = RunModeFormal
	}
	if o.TenantID, err = ParseTenantID(tenant); err != nil {
		return Operator{}, invalidOperator("the business tenant is missing or malformed")
	}
	if err := o.Validate(); err != nil {
		return Operator{}, err
	}
	return o, nil
}

// singleHeader returns the value of a header that may be sent at most once.
func singleHeader(h http.Header, name string) (string, error) {
	values := h.Values(name)
	switch len(values) {
	case 0:
		return "", nil
	case 1:
		return values[0], nil
	}
	return "", invalidOperator("a header of the operator context was sent more than once")
}

type operatorKey struct{}

// ContextWithOperator returns a context carrying the operator context of a
// call made for a user, once the receiver has verified it.
func ContextWithOperator(ctx context.Context, o Operator) context.Context {
	return context.WithValue(ctx, operatorKey{}, o)
}

// OperatorFromContext returns the operator context stored with
// ContextWithOperator, and whether there is one.
func OperatorFromContext(ctx context.Context) (Operator, bool) {
	o, ok := ctx.Value(operatorKey{}).(Operator)
	return o, ok
}

type tenantScopeKey struct{}

// ContextWithTenantScope returns a context carrying the business tenant
// resolved for the request.
func ContextWithTenantScope(ctx context.Context, s TenantScope) context.Context {
	return context.WithValue(ctx, tenantScopeKey{}, s)
}

// TenantScopeFromContext returns the business tenant stored with
// ContextWithTenantScope, and whether there is one. Without one the zero
// TenantScope is returned, whose Require fails.
func TenantScopeFromContext(ctx context.Context) (TenantScope, bool) {
	s, ok := ctx.Value(tenantScopeKey{}).(TenantScope)
	return s, ok
}

// IsPlatformAdmin reports whether the user is a platform administrator.
func (u *User) IsPlatformAdmin() bool {
	return u != nil && u.AccountType == AccountPlatform && u.Identity == IdentityPlatformAdmin && u.TenantID == 0
}

// IsTenantAdmin reports whether the user is an administrator of the tenant
// TenantID.
func (u *User) IsTenantAdmin() bool {
	return u != nil && u.AccountType == AccountTenant && u.Identity == IdentityTenantAdmin && u.TenantID > 1
}

// IsTenantUser reports whether the user is an ordinary employee of the
// tenant TenantID. It is false for a tenant administrator.
func (u *User) IsTenantUser() bool {
	return u != nil && u.AccountType == AccountTenant && u.Identity == IdentityTenantUser && u.TenantID > 1
}

// BusinessTenant resolves the business tenant of a request made by the
// user; see ResolveBusinessTenant. requested is the value of the
// X-Business-Tenant-Id header.
func (u *User) BusinessTenant(requested string) (TenantScope, error) {
	if u == nil {
		return TenantScope{}, invalidIdentity("there is no signed-in user")
	}
	return ResolveBusinessTenant(u.AccountType, u.TenantID, requested)
}

// IsPlatformAdmin reports whether the caller is a user who is a platform
// administrator. It is false for every system token.
func (i *Identity) IsPlatformAdmin() bool {
	return i != nil && i.PrincipalType == PrincipalUser && i.AccountType == AccountPlatform && i.Identity == IdentityPlatformAdmin && i.TenantID == 0
}

// IsTenantAdmin reports whether the caller is a user who is an
// administrator of the tenant TenantID. It is false for every system token.
func (i *Identity) IsTenantAdmin() bool {
	return i != nil && i.PrincipalType == PrincipalUser && i.AccountType == AccountTenant && i.Identity == IdentityTenantAdmin && i.TenantID > 1
}

// IsTenantUser reports whether the caller is a user who is an ordinary
// employee of the tenant TenantID. It is false for a tenant administrator
// and for every system token.
func (i *Identity) IsTenantUser() bool {
	return i != nil && i.PrincipalType == PrincipalUser && i.AccountType == AccountTenant && i.Identity == IdentityTenantUser && i.TenantID > 1
}

// BusinessTenant resolves the business tenant of a request made with a
// user-delegated token; see ResolveBusinessTenant. A system token has no
// account type and is refused with an error matching ErrInvalidIdentity.
func (i *Identity) BusinessTenant(requested string) (TenantScope, error) {
	if i == nil || i.PrincipalType != PrincipalUser {
		return TenantScope{}, invalidIdentity("the caller is not a user")
	}
	return ResolveBusinessTenant(i.AccountType, i.TenantID, requested)
}

// identityClaims are the identity claims IAM puts, whatever the scopes, into
// ID tokens, UserInfo responses and user-delegated access tokens.
type identityClaims struct {
	AccountType  string          `json:"account_type"`
	Identity     string          `json:"identity"`
	TenantID     json.RawMessage `json:"tenant_id"`
	TenantName   string          `json:"tenant_name"`
	TenantDomain string          `json:"tenant_domain"`
}

// verifiedIdentity is the content of identity claims that passed the checks.
type verifiedIdentity struct {
	accountType, identity    string
	tenantID                 int64
	tenantName, tenantDomain string
}

// verify applies ValidateIdentity to the claims. The tenant ID must be a
// JSON number, and a platform account must carry none of the tenant claims.
// The reasons never repeat claim values.
func (c *identityClaims) verify() (verifiedIdentity, error) {
	var tenantID int64
	if raw := bytes.TrimSpace(c.TenantID); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		// A JSON string, a fraction, a negative number, 0 and 1 all fail here.
		id, err := ParseTenantID(string(raw))
		if err != nil {
			return verifiedIdentity{}, invalidIdentity("the tenant ID is not a number greater than 1")
		}
		tenantID = id
	}
	if err := ValidateIdentity(c.AccountType, c.Identity, tenantID); err != nil {
		return verifiedIdentity{}, err
	}
	if c.AccountType == AccountPlatform && (c.TenantName != "" || c.TenantDomain != "") {
		return verifiedIdentity{}, invalidIdentity("a platform account must not carry a tenant")
	}
	return verifiedIdentity{
		accountType: c.AccountType, identity: c.Identity, tenantID: tenantID,
		tenantName: c.TenantName, tenantDomain: c.TenantDomain,
	}, nil
}
