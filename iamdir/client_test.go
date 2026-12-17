package iamdir_test

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	iam "github.com/nixuw/iam-go-sdk"
	"github.com/nixuw/iam-go-sdk/iamdir"
	"github.com/nixuw/iam-go-sdk/iamtest"
)

func TestClientConfig(t *testing.T) {
	e := newEnv(t)
	caller, err := iam.NewCaller(ctx, iam.CallerConfig{
		Issuer: e.iss.URL(), ClientID: mirrorID, Credential: iam.ClientSecret("mirror-secret-for-tests"), HTTPClient: e.iss.HTTPClient(),
	})
	if err != nil {
		t.Fatal(err)
	}
	good := iamdir.ClientConfig{Caller: caller, BaseURL: e.iss.URL(), Resource: iamtest.DirectoryResource}
	if _, err := iamdir.NewClient(good); err != nil {
		t.Fatalf("a complete configuration was refused: %v", err)
	}
	for name, mutate := range map[string]func(*iamdir.ClientConfig){
		"no caller":             func(c *iamdir.ClientConfig) { c.Caller = nil },
		"no address":            func(c *iamdir.ClientConfig) { c.BaseURL = "" },
		"address without host":  func(c *iamdir.ClientConfig) { c.BaseURL = "/api/directory/v1" },
		"address with a query":  func(c *iamdir.ClientConfig) { c.BaseURL += "?tenant_id=1001" },
		"no resource":           func(c *iamdir.ClientConfig) { c.Resource = "" },
		"resource with a space": func(c *iamdir.ClientConfig) { c.Resource = "urn:iam:app: directory" },
		"empty permission code": func(c *iamdir.ClientConfig) { c.Scopes = []string{""} },
		"negative page size":    func(c *iamdir.ClientConfig) { c.PageSize = -1 },
	} {
		cfg := good
		mutate(&cfg)
		var ce *iam.ConfigError
		if c, err := iamdir.NewClient(cfg); c != nil || !errors.As(err, &ce) {
			t.Errorf("%s: got %v, want an *iam.ConfigError", name, err)
		}
	}
}

func TestClientReadsTheDirectory(t *testing.T) {
	e := newEnv(t)
	e.seed()

	tenants, err := e.client.Tenants(ctx, time.Time{})
	if err != nil || len(tenants) != 2 {
		t.Fatalf("Tenants: %+v, %v", tenants, err)
	}
	if one := tenants[0]; one.ID != 1001 || one.Name != "Example One" || one.LoginDomain != "one.example.test" || !one.Active() || one.UpdatedAt.IsZero() {
		t.Fatalf("tenant: %+v", one)
	}
	// updated_since is inclusive and selects by the time of the last change.
	if got, err := e.client.Tenants(ctx, tenants[1].UpdatedAt); err != nil || len(got) != 1 || got[0].ID != 1002 {
		t.Fatalf("Tenants since the second one changed: %+v, %v", got, err)
	}
	if got, err := e.client.Tenants(ctx, tenants[1].UpdatedAt.Add(time.Microsecond)); err != nil || len(got) != 0 {
		t.Fatalf("Tenants since later: %+v, %v", got, err)
	}

	depts, err := e.client.Departments(ctx, iamdir.DepartmentQuery{TenantID: 1001})
	if err != nil || len(depts) != 4 {
		t.Fatalf("Departments: %+v, %v", depts, err)
	}
	byID := map[int64]iamdir.Department{}
	for _, d := range depts {
		byID[d.ID] = d
	}
	if root := byID[1]; root.ParentID != 0 || root.Path != "/1/" || root.TenantID != 1001 || root.Deleted() {
		t.Fatalf("root department (parent_id null): %+v", root)
	}
	if legal := byID[12]; legal.ParentID != 3 || legal.Path != "/1/3/12/" || legal.Name != "Legal" || legal.Status != iamdir.StatusActive ||
		!slices.Equal(legal.ManagerUserIDs, []string{wangID, liID}) || legal.Source != "local" {
		t.Fatalf("department: %+v", legal)
	}
	if all, err := e.client.Departments(ctx, iamdir.DepartmentQuery{}); err != nil || len(all) != 5 {
		t.Fatalf("departments of all tenants: %d, %v", len(all), err)
	}
	e.dir.DeleteDepartment(5)
	if live, err := e.client.Departments(ctx, iamdir.DepartmentQuery{TenantID: 1001}); err != nil || len(live) != 3 {
		t.Fatalf("a deleted department must not be listed: %d, %v", len(live), err)
	}
	withGone, err := e.client.Departments(ctx, iamdir.DepartmentQuery{TenantID: 1001, IncludeDeleted: true})
	if err != nil || len(withGone) != 4 {
		t.Fatalf("include_deleted: %d, %v", len(withGone), err)
	}
	if last := withGone[len(withGone)-1]; last.ID != 5 || !last.Deleted() || last.DeletedAt == nil {
		t.Fatalf("the tombstone comes last (latest change): %+v", last)
	}

	// One account, every field.
	wang, err := e.client.User(ctx, wangID)
	if err != nil {
		t.Fatal(err)
	}
	if wang.ID != wangID || wang.TenantID != 1001 || wang.Username != "wx" || wang.DisplayName != "Wang Xin" || wang.EmployeeNo != "10023" ||
		wang.Position != "Counsel" || wang.Status != iamdir.StatusActive || wang.IsTenantAdmin || !wang.LoginEnabled ||
		!slices.Equal(wang.DepartmentIDs, []int64{12, 5}) || wang.PrimaryDepartmentID != 12 || wang.HiredAt != "2026-01-02" || wang.ResignedAt != "" ||
		wang.Source != "local" || wang.UpdatedAt.IsZero() || wang.Deleted() || !wang.Effective() {
		t.Fatalf("account: %+v", wang)
	}
	// The grant has no contact permission: the fields are not there at all.
	if wang.HasContact || wang.Email != "" || wang.Mobile != "" {
		t.Fatalf("contact fields without the permission: %+v", wang)
	}

	// Not in the enterprise directory: unknown IDs and platform accounts.
	for _, id := range []string{"c0000000-0000-4000-8000-00000000dead", "", "../tenants", "a b", "x/y"} {
		if u, err := e.client.User(ctx, id); u != nil || !errors.Is(err, iamdir.ErrNotFound) {
			t.Errorf("User(%q): %+v, %v; want ErrNotFound", id, u, err)
		}
	}
	// A deleted account is a tombstone, not "not found".
	e.dir.DeleteUser(zhaoID)
	gone, err := e.client.User(ctx, zhaoID)
	if err != nil || !gone.Deleted() || gone.DeletedAt == nil || gone.Effective() {
		t.Fatalf("tombstone: %+v, %v", gone, err)
	}
}

func TestClientListsUsers(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.dir.SetPageSize(2, 3)
	list := func(q iamdir.UserQuery) (ids []string, pages int) {
		t.Helper()
		err := e.client.Users(ctx, q, func(page []iamdir.User) error {
			pages++
			for _, u := range page {
				ids = append(ids, u.ID)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("Users(%+v): %v", q, err)
		}
		return ids, pages
	}

	// Five accounts in pages of two, oldest change first, nobody twice.
	before := e.iss.Requests(iamtest.PathDirectory + "/users")
	ids, pages := list(iamdir.UserQuery{})
	if !slices.Equal(ids, []string{adminA, wangID, liID, zhaoID, adminB}) || pages != 3 {
		t.Fatalf("all accounts: %v in %d pages", ids, pages)
	}
	if n := e.iss.Requests(iamtest.PathDirectory+"/users") - before; n != 3 {
		t.Fatalf("%d requests for three pages", n)
	}
	if ids, pages = list(iamdir.UserQuery{Limit: 3}); len(ids) != 5 || pages != 2 {
		t.Fatalf("limit 3: %v in %d pages", ids, pages)
	}
	// A limit above the maximum of IAM is refused by IAM.
	var api *iamdir.APIError
	if err := e.client.Users(ctx, iamdir.UserQuery{Limit: 4}, func([]iamdir.User) error { return nil }); !errors.As(err, &api) ||
		api.Status != http.StatusBadRequest || api.Code != "INVALID_PARAMETER" || api.RequestID == "" {
		t.Fatalf("limit above the maximum: %v", err)
	}

	if ids, _ = list(iamdir.UserQuery{TenantID: 1002}); !slices.Equal(ids, []string{adminB}) {
		t.Fatalf("tenant 1002: %v", ids)
	}
	if ids, _ = list(iamdir.UserQuery{AdminsOnly: true}); !slices.Equal(ids, []string{adminA, adminB}) {
		t.Fatalf("admins_only: %v", ids)
	}
	if ids, _ = list(iamdir.UserQuery{TenantID: 1001, AdminsOnly: true}); !slices.Equal(ids, []string{adminA}) {
		t.Fatalf("admins of tenant 1001: %v", ids)
	}
	if ids, _ = list(iamdir.UserQuery{DepartmentID: 12}); !slices.Equal(ids, []string{wangID, liID}) {
		t.Fatalf("department 12: %v", ids)
	}

	// Statuses, and what counts as an effective employee.
	li := iamtest.DirectoryUser(liID, 1001, "li", 12)
	li.Status = iamdir.StatusResigned
	li.ResignedAt = "2026-11-30"
	e.dir.PutUser(li)
	zhao := iamtest.DirectoryUser(zhaoID, 1001, "zhao", 5)
	zhao.Status = iamdir.StatusLocked
	e.dir.PutUser(zhao)
	if ids, _ = list(iamdir.UserQuery{Status: []string{iamdir.StatusResigned, iamdir.StatusDisabled}}); !slices.Equal(ids, []string{liID}) {
		t.Fatalf("resigned or disabled: %v", ids)
	}
	effective := map[string]bool{}
	if err := e.client.Users(ctx, iamdir.UserQuery{}, func(page []iamdir.User) error {
		for i := range page {
			effective[page[i].ID] = page[i].Effective()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !effective[adminA] || !effective[zhaoID] || effective[liID] {
		t.Fatalf("active and locked are effective, resigned is not: %v", effective)
	}

	// Tombstones only on request; changes since a moment.
	mark := e.dir.PutUser(iamtest.DirectoryUser(wangID, 1001, "wx", 12)).UpdatedAt
	e.dir.DeleteUser(adminB)
	if ids, _ = list(iamdir.UserQuery{}); len(ids) != 4 || slices.Contains(ids, adminB) {
		t.Fatalf("a deleted account must not be listed: %v", ids)
	}
	var tombstones []string
	if err := e.client.Users(ctx, iamdir.UserQuery{UpdatedSince: mark, IncludeDeleted: true}, func(page []iamdir.User) error {
		for i := range page {
			ids = append(ids, page[i].ID)
			if page[i].Deleted() {
				tombstones = append(tombstones, page[i].ID)
			}
		}
		return nil
	}); err != nil || !slices.Equal(tombstones, []string{adminB}) {
		t.Fatalf("changes since the mark: tombstones %v, %v", tombstones, err)
	}

	// The function may end the listing.
	stop := errors.New("enough")
	calls := 0
	if err := e.client.Users(ctx, iamdir.UserQuery{}, func([]iamdir.User) error { calls++; return stop }); err != stop || calls != 1 {
		t.Fatalf("an error of the page function must end the listing: %v after %d calls", err, calls)
	}
}

func TestClientContactFields(t *testing.T) {
	e := newEnv(t, iamdir.ScopeTenantsRead, iamdir.ScopeDepartmentsRead, iamdir.ScopeUsersRead, iamdir.ScopeUsersContact)
	e.seed()
	wang, err := e.client.User(ctx, wangID)
	if err != nil || !wang.HasContact || wang.Email != "wx@one.example.test" || !wang.EmailVerified || wang.Mobile != "13800000000" {
		t.Fatalf("contact fields with the permission: %+v, %v", wang, err)
	}
	// An account without an address still shows that contact data was sent.
	li, err := e.client.User(ctx, liID)
	if err != nil || !li.HasContact || li.Email != "" || li.Mobile != "" {
		t.Fatalf("account without contact data: %+v, %v", li, err)
	}
}

func TestClientFailures(t *testing.T) {
	// A grant that does not cover accounts.
	limited := newEnv(t, iamdir.ScopeTenantsRead)
	limited.seed()
	if _, err := limited.client.Tenants(ctx, time.Time{}); err != nil {
		t.Fatalf("tenants with directory.tenants.read: %v", err)
	}
	err := limited.client.Users(ctx, iamdir.UserQuery{}, func([]iamdir.User) error { return nil })
	if !errors.Is(err, iam.ErrInsufficientScope) {
		t.Fatalf("accounts without directory.users.read: %v", err)
	}
	if _, err := limited.client.Departments(ctx, iamdir.DepartmentQuery{}); !errors.Is(err, iam.ErrInsufficientScope) {
		t.Fatalf("departments without directory.departments.read: %v", err)
	}

	e := newEnv(t)
	e.seed()
	users := iamtest.PathDirectory + "/users"
	// Rate limited: wait as long as IAM says, then go on.
	e.iss.Fail(users, iamtest.Fault{Status: http.StatusTooManyRequests, Error: "RATE_LIMITED", RetryAfter: 7, Times: 2})
	n := 0
	if err := e.client.Users(ctx, iamdir.UserQuery{}, func(p []iamdir.User) error { n += len(p); return nil }); err != nil || n != 5 {
		t.Fatalf("listing after two rate-limited attempts: %d accounts, %v", n, err)
	}
	if !slices.Equal(*e.waits, []time.Duration{7 * time.Second, 7 * time.Second}) {
		t.Fatalf("waits: %v", *e.waits)
	}
	// Still rate limited after three repetitions: the error comes back.
	*e.waits = nil
	e.iss.Fail(users, iamtest.Fault{Status: http.StatusTooManyRequests, Error: "RATE_LIMITED", RetryAfter: 600, Times: 4})
	var api *iamdir.APIError
	err = e.client.Users(ctx, iamdir.UserQuery{}, func([]iamdir.User) error { return nil })
	if !errors.As(err, &api) || api.Status != http.StatusTooManyRequests || api.Code != "RATE_LIMITED" {
		t.Fatalf("rate limited for good: %v", err)
	}
	if len(*e.waits) != 3 || (*e.waits)[0] != 30*time.Second {
		t.Fatalf("three waits, none longer than 30s: %v", *e.waits)
	}
	// A server error is not repeated and not mistaken for "not found".
	e.iss.Fail(users+"/"+wangID, iamtest.Fault{Status: http.StatusInternalServerError, Error: "INTERNAL"})
	if u, err := e.client.User(ctx, wangID); u != nil || !errors.As(err, &api) || api.Status != 500 || errors.Is(err, iamdir.ErrNotFound) {
		t.Fatalf("server error: %+v, %v", u, err)
	}
	// IAM unreachable: an error that reveals no token.
	e.iss.SetDown(true)
	_, err = e.client.Tenants(ctx, time.Time{})
	e.iss.SetDown(false)
	if err == nil {
		t.Fatal("a request to an unreachable IAM succeeded")
	}
	for _, secret := range e.iss.Sensitive() {
		if secret != "" && strings.Contains(err.Error(), secret) {
			t.Fatal("the error message contains a secret")
		}
	}
	// A cancelled context ends the listing.
	cancelled, cancel := contextCancelled()
	defer cancel()
	if _, err := e.client.Tenants(cancelled, time.Time{}); !errors.Is(err, cancelled.Err()) {
		t.Fatalf("cancelled context: %v", err)
	}
}
