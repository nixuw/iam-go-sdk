package iam_test

import (
	"errors"
	"net/http"
	"testing"

	iam "github.com/nixuw/iam-go-sdk"
)

// The combinations of section 2 of the cross-repository contract: two
// account types, three identities, and nothing in between.
func TestValidateIdentity(t *testing.T) {
	for _, ok := range []struct {
		accountType, identity string
		tenantID              int64
	}{
		{iam.AccountPlatform, iam.IdentityPlatformAdmin, 0},
		{iam.AccountTenant, iam.IdentityTenantAdmin, 1001},
		{iam.AccountTenant, iam.IdentityTenantUser, 2},
	} {
		if err := iam.ValidateIdentity(ok.accountType, ok.identity, ok.tenantID); err != nil {
			t.Errorf("%+v must be valid: %v", ok, err)
		}
	}
	for name, bad := range map[string]struct {
		accountType, identity string
		tenantID              int64
	}{
		"account type missing":                 {"", iam.IdentityPlatformAdmin, 0},
		"everything missing":                   {"", "", 0},
		"account type missing, tenant present": {"", iam.IdentityTenantUser, 1001},
		"unknown account type":                 {"ADMIN", iam.IdentityPlatformAdmin, 0},
		"account type in lower case":           {"platform", iam.IdentityPlatformAdmin, 0},
		"platform account as tenant admin":     {iam.AccountPlatform, iam.IdentityTenantAdmin, 0},
		"platform account without identity":    {iam.AccountPlatform, "", 0},
		"platform account with a tenant":       {iam.AccountPlatform, iam.IdentityPlatformAdmin, 1001},
		"tenant account as platform admin":     {iam.AccountTenant, iam.IdentityPlatformAdmin, 1001},
		"tenant account without identity":      {iam.AccountTenant, "", 1001},
		"tenant account without tenant":        {iam.AccountTenant, iam.IdentityTenantUser, 0},
		"tenant account in tenant 1":           {iam.AccountTenant, iam.IdentityTenantAdmin, 1},
		"tenant account in a negative tenant":  {iam.AccountTenant, iam.IdentityTenantUser, -1001},
		"tenant admin without tenant":          {iam.AccountTenant, iam.IdentityTenantAdmin, 0},
		"platform admin identity, no tenant":   {iam.AccountTenant, iam.IdentityPlatformAdmin, 0},
	} {
		err := iam.ValidateIdentity(bad.accountType, bad.identity, bad.tenantID)
		if !errors.Is(err, iam.ErrInvalidIdentity) || !errors.Is(err, iam.ErrInvalidToken) {
			t.Errorf("%s: got %v, want an error matching ErrInvalidIdentity and ErrInvalidToken", name, err)
		}
	}
	// The relation between the two sentinels holds one way only.
	if !errors.Is(iam.ErrInvalidIdentity, iam.ErrInvalidToken) || errors.Is(iam.ErrInvalidToken, iam.ErrInvalidIdentity) {
		t.Fatal("ErrInvalidIdentity must match ErrInvalidToken, and not the other way round")
	}
}

func TestTenantIDText(t *testing.T) {
	for in, want := range map[string]int64{"2": 2, "1001": 1001, "9223372036854775807": 9223372036854775807} {
		if got, err := iam.ParseTenantID(in); err != nil || got != want {
			t.Errorf("ParseTenantID(%q) = %d, %v", in, got, err)
		}
		if got := iam.FormatTenantID(want); got != in {
			t.Errorf("FormatTenantID(%d) = %q", want, got)
		}
	}
	for _, bad := range []string{"", "0", "1", "-1001", "+1001", "01001", " 1001", "1001 ", "1001\n", "1,001", "1001.0", "1e3", "0x3e9", "１００１", "abc", "9223372036854775808", "99999999999999999999"} {
		if id, err := iam.ParseTenantID(bad); !errors.Is(err, iam.ErrInvalidTenantID) || id != 0 {
			t.Errorf("ParseTenantID(%q) = %d, %v; want ErrInvalidTenantID", bad, id, err)
		}
	}
	// "No tenant" is never written as a number.
	for _, none := range []int64{0, 1, -5} {
		if got := iam.FormatTenantID(none); got != "" {
			t.Errorf("FormatTenantID(%d) = %q, want the empty string", none, got)
		}
	}
}

// Section 5.1 of the plan: which tenant a request works in.
func TestResolveBusinessTenant(t *testing.T) {
	type want struct {
		scope iam.TenantScope
		err   error
	}
	for name, tc := range map[string]struct {
		accountType string
		home        int64
		requested   string
		want        want
	}{
		"tenant account, no header":           {iam.AccountTenant, 1001, "", want{scope: iam.TenantScope{TenantID: 1001}}},
		"tenant account, own tenant":          {iam.AccountTenant, 1001, "1001", want{scope: iam.TenantScope{TenantID: 1001}}},
		"tenant account, another tenant":      {iam.AccountTenant, 1001, "1002", want{err: iam.ErrTenantMismatch}},
		"tenant account, own tenant padded":   {iam.AccountTenant, 1001, "01001", want{err: iam.ErrTenantMismatch}},
		"tenant account, tenant 0":            {iam.AccountTenant, 1001, "0", want{err: iam.ErrTenantMismatch}},
		"tenant account, garbage":             {iam.AccountTenant, 1001, "all", want{err: iam.ErrTenantMismatch}},
		"platform account, no header":         {iam.AccountPlatform, 0, "", want{scope: iam.TenantScope{All: true}}},
		"platform account, a tenant":          {iam.AccountPlatform, 0, "1002", want{scope: iam.TenantScope{TenantID: 1002}}},
		"platform account, tenant 0":          {iam.AccountPlatform, 0, "0", want{err: iam.ErrTenantMismatch}},
		"platform account, tenant 1":          {iam.AccountPlatform, 0, "1", want{err: iam.ErrTenantMismatch}},
		"platform account, garbage":           {iam.AccountPlatform, 0, "1002;1003", want{err: iam.ErrTenantMismatch}},
		"platform account with a home tenant": {iam.AccountPlatform, 1001, "", want{err: iam.ErrInvalidIdentity}},
		"tenant account without home tenant":  {iam.AccountTenant, 0, "", want{err: iam.ErrInvalidIdentity}},
		"tenant account, home tenant 1":       {iam.AccountTenant, 1, "1", want{err: iam.ErrInvalidIdentity}},
		"no account type":                     {"", 0, "", want{err: iam.ErrInvalidIdentity}},
		"no account type, asks for a tenant":  {"", 0, "1001", want{err: iam.ErrInvalidIdentity}},
		"unknown account type":                {"SERVICE", 0, "1001", want{err: iam.ErrInvalidIdentity}},
	} {
		got, err := iam.ResolveBusinessTenant(tc.accountType, tc.home, tc.requested)
		if tc.want.err != nil {
			if !errors.Is(err, tc.want.err) || got != (iam.TenantScope{}) {
				t.Errorf("%s: got %+v, %v; want %v", name, got, err, tc.want.err)
			}
			continue
		}
		if err != nil || got != tc.want.scope {
			t.Errorf("%s: got %+v, %v; want %+v", name, got, err, tc.want.scope)
		}
	}

	// Require: "all enterprises" is not a tenant, and neither is the zero value.
	if id, err := (iam.TenantScope{TenantID: 1001}).Require(); err != nil || id != 1001 {
		t.Fatalf("Require of a tenant: %d, %v", id, err)
	}
	for _, s := range []iam.TenantScope{{All: true}, {}, {TenantID: 1}, {TenantID: 1001, All: true}} {
		if id, err := s.Require(); !errors.Is(err, iam.ErrTenantRequired) || id != 0 {
			t.Errorf("Require of %+v: %d, %v; want ErrTenantRequired", s, id, err)
		}
	}

	// The same decision from a signed-in user and from a verified caller.
	admin := &iam.User{AccountType: iam.AccountPlatform, Identity: iam.IdentityPlatformAdmin}
	if s, err := admin.BusinessTenant("1002"); err != nil || s.TenantID != 1002 {
		t.Fatalf("User.BusinessTenant: %+v, %v", s, err)
	}
	if _, err := (*iam.User)(nil).BusinessTenant(""); !errors.Is(err, iam.ErrInvalidIdentity) {
		t.Fatalf("BusinessTenant of no user: %v", err)
	}
	employee := &iam.Identity{PrincipalType: iam.PrincipalUser, AccountType: iam.AccountTenant, Identity: iam.IdentityTenantUser, TenantID: 1001}
	if s, err := employee.BusinessTenant(""); err != nil || s.TenantID != 1001 {
		t.Fatalf("Identity.BusinessTenant: %+v, %v", s, err)
	}
	service := &iam.Identity{PrincipalType: iam.PrincipalService, AccountType: iam.AccountPlatform, Identity: iam.IdentityPlatformAdmin}
	if _, err := service.BusinessTenant(""); !errors.Is(err, iam.ErrInvalidIdentity) {
		t.Fatalf("a system token has no business tenant of its own: %v", err)
	}
}

func TestIdentityPredicates(t *testing.T) {
	type flags struct{ platformAdmin, tenantAdmin, tenantUser bool }
	for name, tc := range map[string]struct {
		accountType, identity string
		tenantID              int64
		want                  flags
	}{
		"platform admin":                 {iam.AccountPlatform, iam.IdentityPlatformAdmin, 0, flags{platformAdmin: true}},
		"tenant admin":                   {iam.AccountTenant, iam.IdentityTenantAdmin, 1001, flags{tenantAdmin: true}},
		"tenant user":                    {iam.AccountTenant, iam.IdentityTenantUser, 1001, flags{tenantUser: true}},
		"nothing":                        {"", "", 0, flags{}},
		"identity without account type":  {"", iam.IdentityPlatformAdmin, 0, flags{}},
		"platform admin with a tenant":   {iam.AccountPlatform, iam.IdentityPlatformAdmin, 1001, flags{}},
		"tenant admin without tenant":    {iam.AccountTenant, iam.IdentityTenantAdmin, 0, flags{}},
		"tenant user in tenant 1":        {iam.AccountTenant, iam.IdentityTenantUser, 1, flags{}},
		"tenant account, platform admin": {iam.AccountTenant, iam.IdentityPlatformAdmin, 0, flags{}},
	} {
		u := &iam.User{AccountType: tc.accountType, Identity: tc.identity, TenantID: tc.tenantID}
		if got := (flags{u.IsPlatformAdmin(), u.IsTenantAdmin(), u.IsTenantUser()}); got != tc.want {
			t.Errorf("User %s: %+v, want %+v", name, got, tc.want)
		}
		id := &iam.Identity{PrincipalType: iam.PrincipalUser, AccountType: tc.accountType, Identity: tc.identity, TenantID: tc.tenantID}
		if got := (flags{id.IsPlatformAdmin(), id.IsTenantAdmin(), id.IsTenantUser()}); got != tc.want {
			t.Errorf("Identity %s: %+v, want %+v", name, got, tc.want)
		}
		// The same fields on a system token mean nothing.
		id.PrincipalType = iam.PrincipalService
		if id.IsPlatformAdmin() || id.IsTenantAdmin() || id.IsTenantUser() {
			t.Errorf("a system token must never have an identity (%s)", name)
		}
	}
	var nobody *iam.User
	var nothing *iam.Identity
	if nobody.IsPlatformAdmin() || nobody.IsTenantAdmin() || nobody.IsTenantUser() || nothing.IsPlatformAdmin() || nothing.IsTenantAdmin() || nothing.IsTenantUser() {
		t.Fatal("nil has no identity")
	}
}

func TestOperator(t *testing.T) {
	employee := iam.Operator{Subject: "0b7c7a3e-user-alice", AccountType: iam.AccountTenant, TenantID: 1001}
	tester := iam.Operator{Subject: "5f0d-platform-root", AccountType: iam.AccountPlatform, TenantID: 1001, Mode: iam.RunModeTest}
	for name, ok := range map[string]iam.Operator{
		"employee, formal by default":  employee,
		"employee, formal":             {Subject: employee.Subject, AccountType: iam.AccountTenant, TenantID: 1001, Mode: iam.RunModeFormal},
		"employee, test":               {Subject: employee.Subject, AccountType: iam.AccountTenant, TenantID: 1001, Mode: iam.RunModeTest},
		"platform administrator, test": tester,
	} {
		if err := ok.Validate(); err != nil {
			t.Errorf("%s must be valid: %v", name, err)
		}
	}
	for name, bad := range map[string]iam.Operator{
		"no subject":                        {AccountType: iam.AccountTenant, TenantID: 1001},
		"subject with a space":              {Subject: "alice smith", AccountType: iam.AccountTenant, TenantID: 1001},
		"subject with a line break":         {Subject: "alice\r\nX-Run-Mode: test", AccountType: iam.AccountTenant, TenantID: 1001},
		"two subjects":                      {Subject: "alice,bob", AccountType: iam.AccountTenant, TenantID: 1001},
		"no account type":                   {Subject: "alice", TenantID: 1001},
		"unknown account type":              {Subject: "alice", AccountType: "SERVICE", TenantID: 1001},
		"no tenant":                         {Subject: "alice", AccountType: iam.AccountTenant},
		"tenant 1":                          {Subject: "alice", AccountType: iam.AccountTenant, TenantID: 1},
		"platform account without tenant":   {Subject: "root", AccountType: iam.AccountPlatform, Mode: iam.RunModeTest},
		"unknown mode":                      {Subject: "alice", AccountType: iam.AccountTenant, TenantID: 1001, Mode: "debug"},
		"platform account, formal":          {Subject: "root", AccountType: iam.AccountPlatform, TenantID: 1001, Mode: iam.RunModeFormal},
		"platform account, mode left out":   {Subject: "root", AccountType: iam.AccountPlatform, TenantID: 1001},
		"platform account, mode upper-case": {Subject: "root", AccountType: iam.AccountPlatform, TenantID: 1001, Mode: "TEST"},
	} {
		if err := bad.Validate(); !errors.Is(err, iam.ErrInvalidOperator) {
			t.Errorf("%s: got %v, want ErrInvalidOperator", name, err)
		}
	}
	if employee.IsTest() || !tester.IsTest() {
		t.Fatal("IsTest")
	}

	// Round trip through headers; an empty mode travels as formal.
	h := http.Header{}
	employee.SetHeaders(h)
	if h.Get(iam.HeaderActingUser) != employee.Subject || h.Get(iam.HeaderActingAccountType) != "TENANT" || h.Get(iam.HeaderBusinessTenant) != "1001" || h.Get(iam.HeaderRunMode) != "formal" {
		t.Fatalf("headers: %v", h)
	}
	got, err := iam.OperatorFromHeaders(h)
	if err != nil || got != (iam.Operator{Subject: employee.Subject, AccountType: iam.AccountTenant, TenantID: 1001, Mode: iam.RunModeFormal}) {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	tester.SetHeaders(h)
	if got, err := iam.OperatorFromHeaders(h); err != nil || got != tester {
		t.Fatalf("round trip of a test operator: %+v, %v", got, err)
	}
	// A missing run mode is formal: fine for an employee, refused for a
	// platform account.
	h.Del(iam.HeaderRunMode)
	if _, err := iam.OperatorFromHeaders(h); !errors.Is(err, iam.ErrInvalidOperator) {
		t.Fatalf("platform account without run mode: %v", err)
	}
	employee.SetHeaders(h)
	h.Del(iam.HeaderRunMode)
	if got, err := iam.OperatorFromHeaders(h); err != nil || got.Mode != iam.RunModeFormal {
		t.Fatalf("employee without run mode: %+v, %v", got, err)
	}

	// What a receiver must refuse.
	for name, mutate := range map[string]func(http.Header){
		"no headers at all":       func(h http.Header) { clear(h) },
		"no acting user":          func(h http.Header) { h.Del(iam.HeaderActingUser) },
		"no account type":         func(h http.Header) { h.Del(iam.HeaderActingAccountType) },
		"no business tenant":      func(h http.Header) { h.Del(iam.HeaderBusinessTenant) },
		"business tenant 0":       func(h http.Header) { h.Set(iam.HeaderBusinessTenant, "0") },
		"business tenant 1":       func(h http.Header) { h.Set(iam.HeaderBusinessTenant, "1") },
		"business tenant padded":  func(h http.Header) { h.Set(iam.HeaderBusinessTenant, " 1001") },
		"two business tenants":    func(h http.Header) { h.Add(iam.HeaderBusinessTenant, "1002") },
		"two tenants in one line": func(h http.Header) { h.Set(iam.HeaderBusinessTenant, "1001, 1002") },
		"two acting users":        func(h http.Header) { h.Add(iam.HeaderActingUser, "mallory") },
		"two run modes":           func(h http.Header) { h.Add(iam.HeaderRunMode, "test") },
		"unknown run mode":        func(h http.Header) { h.Set(iam.HeaderRunMode, "dry-run") },
		"unknown account type":    func(h http.Header) { h.Set(iam.HeaderActingAccountType, "tenant") },
		"platform account formal": func(h http.Header) { h.Set(iam.HeaderActingAccountType, "PLATFORM") },
	} {
		h := http.Header{}
		employee.SetHeaders(h)
		mutate(h)
		if got, err := iam.OperatorFromHeaders(h); !errors.Is(err, iam.ErrInvalidOperator) || got != (iam.Operator{}) {
			t.Errorf("%s: got %+v, %v; want ErrInvalidOperator", name, got, err)
		}
	}

	// SetHeaders never leaves a stale value behind for a part it cannot write.
	h = http.Header{}
	tester.SetHeaders(h)
	iam.Operator{Subject: "alice", AccountType: iam.AccountTenant}.SetHeaders(h)
	if _, present := h[iam.HeaderBusinessTenant]; present {
		t.Fatalf("a tenant that is not valid must be removed, not kept from before: %v", h)
	}
	if _, err := iam.OperatorFromHeaders(h); !errors.Is(err, iam.ErrInvalidOperator) {
		t.Fatalf("operator without tenant: %v", err)
	}

	// Context helpers.
	if _, ok := iam.OperatorFromContext(ctx); ok {
		t.Fatal("no operator in an empty context")
	}
	if got, ok := iam.OperatorFromContext(iam.ContextWithOperator(ctx, tester)); !ok || got != tester {
		t.Fatalf("operator from context: %+v", got)
	}
	if s, ok := iam.TenantScopeFromContext(ctx); ok || s != (iam.TenantScope{}) {
		t.Fatal("no tenant scope in an empty context")
	}
	if s, ok := iam.TenantScopeFromContext(iam.ContextWithTenantScope(ctx, iam.TenantScope{TenantID: 1001})); !ok || s.TenantID != 1001 {
		t.Fatalf("tenant scope from context: %+v", s)
	}
}
