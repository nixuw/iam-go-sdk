package iamtest

import "fmt"

// The tenant of test users and user tokens that name none. IAM assigns
// tenant IDs from 1001 on and never 0 or 1.
const (
	DefaultTenantID     int64 = 1001
	DefaultTenantName         = "Example Tenant"
	DefaultTenantDomain       = "tenant.example.test"
)

// The values of the account_type and identity claims.
const (
	accountPlatform = "PLATFORM"
	accountTenant   = "TENANT"
	platformAdmin   = "PLATFORM_ADMIN"
	tenantAdmin     = "TENANT_ADMIN"
	tenantUser      = "TENANT_USER"
)

// PlatformAdmin returns a platform administrator: a platform account, which
// belongs to no tenant. Set further fields (Name, Username, …) on the
// result.
func PlatformAdmin(subject string) User {
	return User{Subject: subject, AccountType: accountPlatform, Identity: platformAdmin}
}

// TenantAdmin returns an administrator of the tenant. A tenantID of 0 means
// DefaultTenantID.
func TenantAdmin(subject string, tenantID int64) User {
	return User{Subject: subject, AccountType: accountTenant, Identity: tenantAdmin, TenantID: tenantID}
}

// TenantUser returns an ordinary employee of the tenant. A tenantID of 0
// means DefaultTenantID.
func TenantUser(subject string, tenantID int64) User {
	return User{Subject: subject, AccountType: accountTenant, Identity: tenantUser, TenantID: tenantID}
}

// LegacyUser returns a user whose ID token and UserInfo response carry no
// identity claims at all, as IAM issued them before account types and
// tenants existed. The SDK must refuse to sign such a user in.
func LegacyUser(subject string) User {
	return User{Subject: subject, Claims: WithoutIdentity()}
}

// WithoutIdentity returns the claim overrides that remove every identity
// claim. Use it as User.Claims or Token.Claims to sign what IAM issued
// before account types and tenants existed.
func WithoutIdentity() map[string]any {
	return map[string]any{"account_type": nil, "identity": nil, "tenant_id": nil, "tenant_name": nil, "tenant_domain": nil}
}

// identityClaims builds the identity claims from the fields that a User and
// a Token share. Empty fields are filled in so that the result is valid:
// nothing given at all is an ordinary employee of the default tenant.
// Fields that are given are passed on as they are, which is how a test
// builds a contradiction such as a platform account with a tenant.
func identityClaims(accountType, identity string, tenantID int64, tenantName, tenantDomain string) map[string]any {
	if accountType == "" {
		accountType = accountTenant
		if identity == platformAdmin {
			accountType = accountPlatform
		}
	}
	if identity == "" {
		identity = tenantUser
		if accountType == accountPlatform {
			identity = platformAdmin
		}
	}
	claims := map[string]any{"account_type": accountType, "identity": identity}
	if accountType == accountPlatform && tenantID == 0 && tenantName == "" && tenantDomain == "" {
		return claims
	}
	if tenantID == 0 && accountType != accountPlatform {
		tenantID = DefaultTenantID
	}
	if tenantID != 0 {
		claims["tenant_id"] = tenantID
		if tenantName == "" {
			tenantName = DefaultTenantName
			if tenantID != DefaultTenantID {
				tenantName = fmt.Sprintf("Tenant %d", tenantID)
			}
		}
		if tenantDomain == "" {
			tenantDomain = DefaultTenantDomain
			if tenantID != DefaultTenantID {
				tenantDomain = fmt.Sprintf("t%d.example.test", tenantID)
			}
		}
	}
	if tenantName != "" {
		claims["tenant_name"] = tenantName
	}
	if tenantDomain != "" {
		claims["tenant_domain"] = tenantDomain
	}
	return claims
}

// override applies claim overrides: a nil value removes the claim.
func override(claims, overrides map[string]any) {
	for k, v := range overrides {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
}

// identityClaims are the identity claims of the user.
func (u User) identityClaims() map[string]any {
	return identityClaims(u.AccountType, u.Identity, u.TenantID, u.TenantName, u.TenantDomain)
}
