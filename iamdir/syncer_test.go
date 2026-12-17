package iamdir_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nixuw/iam-go-sdk/iamdir"
	"github.com/nixuw/iam-go-sdk/iamtest"
)

// recorder is a Store that remembers the order in which departments were
// saved.
type recorder struct {
	*iamtest.DirectoryStore
	mu    sync.Mutex
	depts []int64
}

func (r *recorder) SaveDepartments(c context.Context, depts []iamdir.Department) error {
	r.mu.Lock()
	for _, d := range depts {
		r.depts = append(r.depts, d.ID)
	}
	r.mu.Unlock()
	return r.DirectoryStore.SaveDepartments(c, depts)
}

func TestSyncerInterval(t *testing.T) {
	for give, want := range map[time.Duration]time.Duration{
		0: time.Minute, -time.Second: time.Minute, 10 * time.Second: time.Minute, time.Minute: time.Minute,
		3 * time.Minute: 3 * time.Minute, 5 * time.Minute: 5 * time.Minute, time.Hour: 5 * time.Minute,
	} {
		if got := iamdir.NewSyncer(nil, nil, iamdir.SyncOptions{Interval: give}).Interval(); got != want {
			t.Errorf("Interval %v became %v, want %v", give, got, want)
		}
	}
	// Without a client or a store there is nothing to run.
	s := iamdir.NewSyncer(nil, nil, iamdir.SyncOptions{})
	if err := s.Run(ctx); err == nil {
		t.Fatal("Run without a client and a store must fail")
	}
	if _, err := s.SyncOnce(ctx, true); err == nil {
		t.Fatal("SyncOnce without a client and a store must fail")
	}
	if _, err := s.EnsureUser(ctx, wangID); err == nil {
		t.Fatal("EnsureUser without a client and a store must fail")
	}
}

// The first round fills the mirror; later rounds bring what changed,
// tombstones included.
func TestSyncFullThenIncremental(t *testing.T) {
	e := newEnv(t)
	e.seed()
	store := &recorder{DirectoryStore: iamtest.NewDirectoryStore()}
	var seen []iamdir.SyncResult
	s := e.syncer(store, iamdir.SyncOptions{OnSynced: func(_ context.Context, r iamdir.SyncResult) { seen = append(seen, r) }})

	res, err := s.SyncOnce(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Full || res.Skipped || res.Tenants != 2 || res.Departments != 5 || res.Users != 5 || res.DeletedUsers+res.DeletedDepartments+res.DeletedTenants != 0 || res.ContactMissing {
		t.Fatalf("first full round: %+v", res)
	}
	if len(seen) != 1 || seen[0] != res {
		t.Fatalf("OnSynced: %+v", seen)
	}
	// Parents are saved before their children.
	if at := slices.Index(store.depts, 12); at < slices.Index(store.depts, 3) || slices.Index(store.depts, 3) < slices.Index(store.depts, 1) {
		t.Fatalf("order of departments: %v", store.depts)
	}
	if tenant, ok := store.Tenant(1002); !ok || tenant.LoginDomain != "two.example.test" {
		t.Fatalf("tenant in the mirror: %+v", tenant)
	}
	if legal, ok := store.Department(12); !ok || legal.Path != "/1/3/12/" || legal.ParentID != 3 || legal.TenantID != 1001 {
		t.Fatalf("department in the mirror: %+v", legal)
	}
	wang, ok := store.User(wangID)
	if !ok || wang.TenantID != 1001 || !slices.Equal(wang.DepartmentIDs, []int64{12, 5}) || wang.PrimaryDepartmentID != 12 || wang.IsTenantAdmin {
		t.Fatalf("account in the mirror: %+v", wang)
	}
	// "In department 3 or below" from the mirror, the one way to decide it.
	var paths []string
	for _, id := range wang.DepartmentIDs {
		d, _ := store.Department(id)
		paths = append(paths, d.Path)
	}
	if hit := iamdir.AncestorsOf(paths); !slices.Contains(hit, 3) || !slices.Contains(hit, 1) || slices.Contains(hit, 20) {
		t.Fatalf("departments the account counts for: %v", hit)
	}
	st := store.State()
	if st.LastFullAt.IsZero() || st.LastSuccessAt.IsZero() || st.TenantsSince.IsZero() || st.DepartmentsSince.IsZero() || st.UsersSince.IsZero() {
		t.Fatalf("state after the first round: %+v", st)
	}

	// Nothing changed: an incremental round a minute later writes nothing.
	e.clock.Advance(time.Minute)
	if res, err = s.SyncOnce(ctx, false); err != nil || res.Full || res.Tenants+res.Departments+res.Users+res.DeletedUsers+res.DeletedDepartments != 0 {
		t.Fatalf("idle incremental round: %+v, %v", res, err)
	}

	// Changes in IAM: an administrator appointed, an employee moved to a new
	// department, one account disabled, one deleted, a department deleted, a
	// tenant renamed and disabled, a new tenant.
	e.clock.Advance(time.Minute)
	e.dir.PutDepartment(iamdir.Department{ID: 40, TenantID: 1001, Name: "Contracts", ParentID: 12})
	li := iamtest.DirectoryUser(liID, 1001, "li", 40)
	li.IsTenantAdmin = true
	e.dir.PutUser(li)
	zhao := iamtest.DirectoryUser(zhaoID, 1001, "zhao", 1)
	zhao.Status = iamdir.StatusDisabled
	e.dir.PutUser(zhao)
	e.dir.DeleteUser(wangID)
	e.dir.DeleteDepartment(5)
	e.dir.PutTenant(iamdir.Tenant{ID: 1002, Name: "Example Two (closed)", LoginDomain: "two.example.test", Status: iamdir.StatusDisabled})
	e.dir.PutTenant(iamdir.Tenant{ID: 1003, Name: "Example Three", LoginDomain: "three.example.test"})
	before := store.State()
	e.clock.Advance(time.Minute)
	res, err = s.SyncOnce(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Full || res.Tenants != 2 || res.Departments != 1 || res.Users != 2 || res.DeletedUsers != 1 || res.DeletedDepartments != 1 || res.DeletedTenants != 0 {
		t.Fatalf("incremental round: %+v", res)
	}
	if got, ok := store.User(liID); !ok || !got.IsTenantAdmin || !slices.Equal(got.DepartmentIDs, []int64{40}) {
		t.Fatalf("appointed and moved: %+v", got)
	}
	// Acceptance U02: placed in a department below a granted one.
	if d, ok := store.Department(40); !ok || !slices.Contains(iamdir.AncestorsOf([]string{d.Path}), 3) {
		t.Fatalf("new department below 3: %+v", d)
	}
	if got, ok := store.User(zhaoID); !ok || got.Effective() || got.Status != iamdir.StatusDisabled {
		t.Fatalf("disabled account: %+v", got)
	}
	if _, ok := store.User(wangID); ok {
		t.Fatal("a deleted account is still in the mirror")
	}
	if _, ok := store.Department(5); ok {
		t.Fatal("a deleted department is still in the mirror")
	}
	if two, _ := store.Tenant(1002); two.Active() || two.Name != "Example Two (closed)" {
		t.Fatalf("disabled tenant: %+v", two)
	}
	if _, ok := store.Tenant(1003); !ok {
		t.Fatal("the new tenant is missing")
	}
	after := store.State()
	if !after.UsersSince.After(before.UsersSince) || !after.DepartmentsSince.After(before.DepartmentsSince) || !after.TenantsSince.After(before.TenantsSince) ||
		!after.LastSuccessAt.After(before.LastSuccessAt) || !after.LastFullAt.Equal(before.LastFullAt) {
		t.Fatalf("state after the incremental round: before %+v, after %+v", before, after)
	}

	// A deleted account that comes back in IAM comes back in the mirror.
	e.clock.Advance(time.Minute)
	e.dir.PutUser(iamtest.DirectoryUser(wangID, 1001, "wx", 12))
	if res, err = s.SyncOnce(ctx, false); err != nil || res.Users != 1 {
		t.Fatalf("round after the account came back: %+v, %v", res, err)
	}
	if _, ok := store.User(wangID); !ok {
		t.Fatal("the account did not come back")
	}
}

// A department that moves takes everything below it along.
func TestSyncDepartmentMove(t *testing.T) {
	e := newEnv(t)
	e.seed()
	store := iamtest.NewDirectoryStore()
	s := e.syncer(store, iamdir.SyncOptions{})
	if _, err := s.SyncOnce(ctx, true); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	e.dir.MoveDepartment(3, 5) // Operations, with Legal below it, goes under Sales
	res, err := s.SyncOnce(ctx, false)
	if err != nil || res.Departments != 2 {
		t.Fatalf("round after the move: %+v, %v", res, err)
	}
	ops, _ := store.Department(3)
	legal, _ := store.Department(12)
	if ops.Path != "/1/5/3/" || ops.ParentID != 5 || legal.Path != "/1/5/3/12/" || legal.ParentID != 3 {
		t.Fatalf("paths after the move: %q, %q", ops.Path, legal.Path)
	}
	sales, _ := store.Department(5)
	if !iamdir.InSubtree(sales.Path, legal.Path) {
		t.Fatal("Legal must now be below Sales")
	}
}

// What only a full reconciliation notices: rows that vanished without a
// tombstone.
func TestSyncReconciliation(t *testing.T) {
	e := newEnv(t)
	e.seed()
	store := iamtest.NewDirectoryStore()
	s := e.syncer(store, iamdir.SyncOptions{})
	if _, err := s.SyncOnce(ctx, true); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	e.dir.PurgeUser(zhaoID)
	e.dir.PurgeDepartment(20)
	e.dir.PurgeUser(adminB)
	e.dir.PurgeTenant(1002)
	// An incremental round cannot know.
	if res, err := s.SyncOnce(ctx, false); err != nil || res.DeletedUsers+res.DeletedDepartments+res.DeletedTenants != 0 {
		t.Fatalf("incremental round: %+v, %v", res, err)
	}
	if _, ok := store.User(zhaoID); !ok {
		t.Fatal("an incremental round must not delete what it did not see")
	}
	res, err := s.SyncOnce(ctx, true)
	if err != nil || res.DeletedUsers != 2 || res.DeletedDepartments != 1 || res.DeletedTenants != 1 {
		t.Fatalf("full round: %+v, %v", res, err)
	}
	tenants, depts, users := store.Deleted()
	if !slices.Equal(tenants, []int64{1002}) || !slices.Equal(depts, []int64{20}) || !slices.Equal(users, []string{zhaoID, adminB}) {
		t.Fatalf("marked as deleted: %v %v %v", tenants, depts, users)
	}
	if len(store.Users()) != 3 {
		t.Fatalf("accounts left: %d", len(store.Users()))
	}
	// Repeating the round changes nothing.
	if res, err = s.SyncOnce(ctx, true); err != nil || res.DeletedUsers+res.DeletedDepartments+res.DeletedTenants != 0 {
		t.Fatalf("second full round: %+v, %v", res, err)
	}
}

// Plan 3.1: "when an external synchronisation did not complete, nobody is
// judged to have left because a record is missing". A round that fails
// anywhere deletes nothing and keeps its watermarks.
func TestSyncFailureLeavesTheMirror(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.dir.SetPageSize(2, 500)
	store := iamtest.NewDirectoryStore()
	s := e.syncer(store, iamdir.SyncOptions{})
	if _, err := s.SyncOnce(ctx, true); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	e.dir.PurgeUser(zhaoID)
	e.dir.PutUser(iamtest.DirectoryUser("a0000000-0000-4000-8000-000000000009", 1001, "new", 1))
	before := store.State()
	unchanged := func(why string) {
		t.Helper()
		if _, _, users := store.Deleted(); len(users) != 0 {
			t.Fatalf("%s: accounts were marked as deleted: %v", why, users)
		}
		if _, ok := store.User(zhaoID); !ok {
			t.Fatalf("%s: the account that the directory no longer lists is gone from the mirror", why)
		}
		if got := store.State(); got != before {
			t.Fatalf("%s: the state moved: %+v", why, got)
		}
	}

	// The listing of accounts breaks on its second page.
	broken := errors.New("connection reset")
	e.net.set(func(r *http.Request) error {
		if r.URL.Path == iamtest.PathDirectory+"/users" && r.URL.Query().Get("cursor") != "" {
			return broken
		}
		return nil
	}, nil)
	saved := store.Calls("SaveUsers") + store.Calls("SaveTenants") + store.Calls("SaveDepartments")
	if _, err := s.SyncOnce(ctx, true); !errors.Is(err, broken) {
		t.Fatalf("full round with a broken listing: %v", err)
	}
	unchanged("broken listing")
	if n := store.Calls("SaveUsers") + store.Calls("SaveTenants") + store.Calls("SaveDepartments"); n != saved {
		t.Fatal("a full round wrote before it had read everything")
	}
	e.net.set(nil, nil)

	// IAM answers the listing of departments with an error.
	e.iss.Fail(iamtest.PathDirectory+"/departments", iamtest.Fault{Status: http.StatusBadGateway, Error: "BAD_GATEWAY"})
	var api *iamdir.APIError
	if _, err := s.SyncOnce(ctx, true); !errors.As(err, &api) || api.Status != http.StatusBadGateway {
		t.Fatalf("full round with a failing endpoint: %v", err)
	}
	unchanged("failing endpoint")

	// The store fails while writing: nothing is deleted afterwards.
	full := errors.New("disk full")
	store.FailNext("SaveUsers", full)
	if _, err := s.SyncOnce(ctx, true); !errors.Is(err, full) {
		t.Fatalf("full round with a failing store: %v", err)
	}
	unchanged("failing store")
	// The store fails while saving the state: the deletions happened, the
	// watermarks did not move, and the next round repeats everything with
	// the same result.
	store.FailNext("SaveState", full)
	if _, err := s.SyncOnce(ctx, true); !errors.Is(err, full) {
		t.Fatalf("full round with a failing SaveState: %v", err)
	}
	if got := store.State(); got != before {
		t.Fatalf("the state moved although saving it failed: %+v", got)
	}
	res, err := s.SyncOnce(ctx, true)
	if err != nil || res.Users != 5 {
		t.Fatalf("the round after the failures: %+v, %v", res, err)
	}
	if _, ok := store.User(zhaoID); ok {
		t.Fatal("after a complete round the vanished account must be gone")
	}
	if got := store.State(); !got.LastFullAt.After(before.LastFullAt) {
		t.Fatalf("state after the successful round: %+v", got)
	}

	// An incremental round that fails keeps its watermark, so the change it
	// missed is read again.
	e.clock.Advance(time.Minute)
	e.dir.DeleteUser(liID)
	before = store.State()
	store.FailNext("DeleteUsers", full)
	if _, err := s.SyncOnce(ctx, false); !errors.Is(err, full) {
		t.Fatalf("incremental round with a failing store: %v", err)
	}
	if got := store.State(); got != before {
		t.Fatalf("the watermark moved past a change that was not applied: %+v", got)
	}
	e.clock.Advance(time.Minute)
	if res, err := s.SyncOnce(ctx, false); err != nil || res.DeletedUsers != 1 {
		t.Fatalf("the incremental round after the failure: %+v, %v", res, err)
	}
	if _, ok := store.User(liID); ok {
		t.Fatal("the tombstone was lost")
	}
}

// The checks taken over from the directory synchronisation of the resource
// platform: a directory that suddenly is empty, or has lost more than half
// of its people, is not applied.
func TestSyncRefusesAShrunkenDirectory(t *testing.T) {
	people := func(e *env, n int) []string {
		var ids []string
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("d0000000-0000-4000-8000-%012d", i)
			e.dir.PutUser(iamtest.DirectoryUser(id, 1001, fmt.Sprintf("user%d", i), 1))
			ids = append(ids, id)
		}
		return ids
	}
	start := func(t *testing.T, users int) (*env, *iamtest.DirectoryStore, *iamdir.Syncer, []string) {
		e := newEnv(t)
		e.dir.PutTenant(iamdir.Tenant{ID: 1001, Name: "Example One", LoginDomain: "one.example.test"})
		e.dir.PutDepartment(iamdir.Department{ID: 1, TenantID: 1001, Name: "Head Office"})
		for id := int64(2); id <= 7; id++ {
			e.dir.PutDepartment(iamdir.Department{ID: id, TenantID: 1001, Name: fmt.Sprint("Team ", id), ParentID: 1})
		}
		ids := people(e, users)
		store := iamtest.NewDirectoryStore()
		s := e.syncer(store, iamdir.SyncOptions{})
		if _, err := s.SyncOnce(ctx, true); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(time.Minute)
		return e, store, s, ids
	}
	refused := func(t *testing.T, store *iamtest.DirectoryStore, s *iamdir.Syncer, users, depts int) {
		t.Helper()
		writes := store.Calls("SaveUsers") + store.Calls("SaveDepartments") + store.Calls("SaveTenants") + store.Calls("SaveState")
		res, err := s.SyncOnce(ctx, true)
		if !errors.Is(err, iamdir.ErrUnsafeSync) {
			t.Fatalf("got %+v, %v; want ErrUnsafeSync", res, err)
		}
		if n := store.Calls("SaveUsers") + store.Calls("SaveDepartments") + store.Calls("SaveTenants") + store.Calls("SaveState"); n != writes {
			t.Fatal("an abandoned round wrote to the mirror")
		}
		if store.Calls("DeleteUsers")+store.Calls("DeleteDepartments")+store.Calls("DeleteTenants") != 0 {
			t.Fatal("an abandoned round deleted from the mirror")
		}
		gotDepts, _ := store.DepartmentIDs(ctx)
		if len(store.Users()) != users || len(gotDepts) != depts {
			t.Fatalf("the mirror changed: %d accounts, %d departments", len(store.Users()), len(gotDepts))
		}
	}

	t.Run("more than half of the effective accounts gone", func(t *testing.T) {
		e, store, s, ids := start(t, 30)
		for _, id := range ids[:16] {
			e.dir.PurgeUser(id)
		}
		refused(t, store, s, 30, 7)
		// An operator who knows that it is true forces it.
		res, err := s.ForceFull(ctx)
		if err != nil || res.DeletedUsers != 16 || len(store.Users()) != 14 {
			t.Fatalf("ForceFull: %+v, %v", res, err)
		}
	})
	t.Run("exactly half is applied", func(t *testing.T) {
		e, store, s, ids := start(t, 30)
		for _, id := range ids[:15] {
			e.dir.PurgeUser(id)
		}
		if res, err := s.SyncOnce(ctx, true); err != nil || res.DeletedUsers != 15 || len(store.Users()) != 15 {
			t.Fatalf("half of the accounts gone: %+v, %v", res, err)
		}
	})
	t.Run("most accounts no longer effective", func(t *testing.T) {
		// Present but resigned counts as gone for this check: it would take
		// their grants away just the same.
		e, store, s, ids := start(t, 30)
		for i, id := range ids[:20] {
			u := iamtest.DirectoryUser(id, 1001, fmt.Sprintf("user%d", i), 1)
			u.Status = iamdir.StatusResigned
			e.dir.PutUser(u)
		}
		refused(t, store, s, 30, 7)
	})
	t.Run("a small directory may shrink", func(t *testing.T) {
		e, store, s, ids := start(t, 20)
		for _, id := range ids[:15] {
			e.dir.PurgeUser(id)
		}
		if res, err := s.SyncOnce(ctx, true); err != nil || res.DeletedUsers != 15 || len(store.Users()) != 5 {
			t.Fatalf("15 of 20 gone: %+v, %v", res, err)
		}
	})
	t.Run("no accounts at all", func(t *testing.T) {
		e, store, s, ids := start(t, 6)
		for _, id := range ids {
			e.dir.PurgeUser(id)
		}
		refused(t, store, s, 6, 7)
	})
	t.Run("no departments at all", func(t *testing.T) {
		e, store, s, _ := start(t, 3)
		for id := int64(1); id <= 7; id++ {
			e.dir.PurgeDepartment(id)
		}
		refused(t, store, s, 3, 7)
		if res, err := s.ForceFull(ctx); err != nil || res.DeletedDepartments != 7 {
			t.Fatalf("ForceFull: %+v, %v", res, err)
		}
	})
	t.Run("no tenants at all", func(t *testing.T) {
		e, store, s, _ := start(t, 3)
		e.dir.PurgeTenant(1001)
		refused(t, store, s, 3, 7)
	})
}

// What IAM cannot have issued is not written.
func TestSyncRefusesMalformedRows(t *testing.T) {
	for name, corrupt := range map[string]func(*env){
		"path does not end in the department": func(e *env) {
			e.dir.PutDepartment(iamdir.Department{ID: 12, TenantID: 1001, Name: "Legal", ParentID: 3, Path: "/1/3/"})
		},
		"path does not match the parent": func(e *env) {
			e.dir.PutDepartment(iamdir.Department{ID: 12, TenantID: 1001, Name: "Legal", ParentID: 3, Path: "/1/5/12/"})
		},
		"root department with a longer path": func(e *env) {
			e.dir.PutDepartment(iamdir.Department{ID: 5, TenantID: 1001, Name: "Sales", Path: "/1/5/"})
		},
		"path with a wildcard": func(e *env) {
			e.dir.PutDepartment(iamdir.Department{ID: 12, TenantID: 1001, Name: "Legal", ParentID: 3, Path: "/1/%/12/"})
		},
		"department without tenant": func(e *env) {
			e.dir.PutDepartment(iamdir.Department{ID: 12, Name: "Legal", ParentID: 3})
		},
		"account without tenant": func(e *env) {
			e.dir.PutUser(iamtest.DirectoryUser(liID, 0, "li", 12))
		},
		"account in tenant 1": func(e *env) {
			e.dir.PutUser(iamtest.DirectoryUser(liID, 1, "li", 12))
		},
		"tenant 1": func(e *env) {
			e.dir.PutTenant(iamdir.Tenant{ID: 1, Name: "Default", LoginDomain: "default.example.test"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, full := range []bool{true, false} {
				e := newEnv(t)
				e.seed()
				store := iamtest.NewDirectoryStore()
				s := e.syncer(store, iamdir.SyncOptions{})
				if _, err := s.SyncOnce(ctx, true); err != nil {
					t.Fatal(err)
				}
				before := store.State()
				e.clock.Advance(time.Minute)
				corrupt(e)
				if _, err := s.SyncOnce(ctx, full); err == nil || errors.Is(err, iamdir.ErrUnsafeSync) {
					t.Fatalf("full=%v: a malformed row was accepted: %v", full, err)
				}
				if legal, _ := store.Department(12); legal.Path != "/1/3/12/" {
					t.Fatalf("full=%v: the malformed path reached the mirror: %q", full, legal.Path)
				}
				if li, _ := store.User(liID); li.TenantID != 1001 {
					t.Fatalf("full=%v: the malformed account reached the mirror: %+v", full, li)
				}
				if _, ok := store.Tenant(1); ok {
					t.Fatalf("full=%v: tenant 1 reached the mirror", full)
				}
				if got := store.State(); got != before {
					t.Fatalf("full=%v: the state moved: %+v", full, got)
				}
			}
		})
	}
}

// An account that a listing misses because it changed while the listing ran
// is looked up before it is judged deleted.
func TestSyncConfirmsBeforeDeleting(t *testing.T) {
	e := newEnv(t)
	e.seed()
	store := iamtest.NewDirectoryStore()
	s := e.syncer(store, iamdir.SyncOptions{})
	if _, err := s.SyncOnce(ctx, true); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	e.dir.PurgeUser(zhaoID) // really gone
	// The listing loses one account that is still there.
	e.net.set(nil, func(r *http.Request, body []byte) []byte {
		if r.URL.Path != iamtest.PathDirectory+"/users" {
			return body
		}
		var page struct {
			Data      []map[string]any `json:"data"`
			Page      map[string]any   `json:"page"`
			RequestID string           `json:"request_id"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return body
		}
		page.Data = slices.DeleteFunc(page.Data, func(u map[string]any) bool { return u["id"] == liID })
		out, _ := json.Marshal(page)
		return out
	})
	res, err := s.SyncOnce(ctx, true)
	if err != nil || res.DeletedUsers != 1 {
		t.Fatalf("full round: %+v, %v", res, err)
	}
	if _, ok := store.User(liID); !ok {
		t.Fatal("an account that still exists was deleted because one listing missed it")
	}
	if _, ok := store.User(zhaoID); ok {
		t.Fatal("the account that is really gone is still in the mirror")
	}
}

// AdminsOnly (Agent Runtime): tenants and their administrators, nothing
// else; whoever stops being an administrator leaves the mirror within one
// round (acceptance U03).
func TestSyncAdminsOnly(t *testing.T) {
	e := newEnv(t, iamdir.ScopeTenantsRead, iamdir.ScopeUsersRead) // no permission for departments needed
	e.seed()
	inner := iamtest.NewDirectoryStore()
	s := e.syncer(adminStore{tenantsAndUsers: inner}, iamdir.SyncOptions{AdminsOnly: true})

	res, err := s.SyncOnce(ctx, true)
	if err != nil || res.Tenants != 2 || res.Users != 2 || res.Departments != 0 {
		t.Fatalf("first round: %+v, %v", res, err)
	}
	ids := func() []string {
		var out []string
		for _, u := range inner.Users() {
			out = append(out, u.ID)
		}
		return out
	}
	if !slices.Equal(ids(), []string{adminA, adminB}) {
		t.Fatalf("administrators in the mirror: %v", ids())
	}
	if n := e.iss.Requests(iamtest.PathDirectory + "/departments"); n != 0 {
		t.Fatalf("%d requests for departments", n)
	}

	// An employee is appointed, an administrator dismissed, a tenant added.
	e.clock.Advance(time.Minute)
	li := iamtest.DirectoryUser(liID, 1001, "li", 12)
	li.IsTenantAdmin = true
	e.dir.PutUser(li)
	e.dir.PutUser(iamtest.DirectoryUser(adminB, 1002, "admin", 20)) // no longer an administrator
	e.dir.PutTenant(iamdir.Tenant{ID: 1003, Name: "Example Three", LoginDomain: "three.example.test"})
	res, err = s.SyncOnce(ctx, false)
	if err != nil || res.Full || res.DeletedUsers != 1 || res.Tenants != 1 {
		t.Fatalf("round after the changes: %+v, %v", res, err)
	}
	if !slices.Equal(ids(), []string{adminA, liID}) {
		t.Fatalf("administrators after the changes: %v", ids())
	}
	if _, _, gone := inner.Deleted(); !slices.Equal(gone, []string{adminB}) {
		t.Fatalf("removed from the mirror: %v", gone)
	}
	if _, ok := inner.Tenant(1003); !ok {
		t.Fatal("the new tenant is missing")
	}
	// A disabled administrator stays in the mirror, as not effective.
	e.clock.Advance(time.Minute)
	li.Status = iamdir.StatusDisabled
	li.UpdatedAt = time.Time{}
	e.dir.PutUser(li)
	if _, err = s.SyncOnce(ctx, false); err != nil {
		t.Fatal(err)
	}
	if got, ok := inner.User(liID); !ok || got.Effective() || !got.IsTenantAdmin {
		t.Fatalf("disabled administrator: %+v", got)
	}
	// A deleted administrator is gone.
	e.clock.Advance(time.Minute)
	e.dir.DeleteUser(liID)
	if res, err = s.SyncOnce(ctx, false); err != nil || res.DeletedUsers != 1 {
		t.Fatalf("round after the deletion: %+v, %v", res, err)
	}
	if !slices.Equal(ids(), []string{adminA}) {
		t.Fatalf("administrators after the deletion: %v", ids())
	}

	// An empty list of administrators is not believed.
	e.clock.Advance(time.Minute)
	e.dir.PutUser(iamtest.DirectoryUser(adminA, 1001, "admin", 1))
	if _, err = s.SyncOnce(ctx, false); !errors.Is(err, iamdir.ErrUnsafeSync) {
		t.Fatalf("no administrators at all: %v", err)
	}
	if !slices.Equal(ids(), []string{adminA}) {
		t.Fatalf("the mirror changed in an abandoned round: %v", ids())
	}
	if res, err = s.ForceFull(ctx); err != nil || res.DeletedUsers != 1 || len(ids()) != 0 {
		t.Fatalf("ForceFull: %+v, %v", res, err)
	}

	// IAM returning accounts that are no administrators (a broken filter)
	// does not make them administrators here.
	e.clock.Advance(time.Minute)
	admin := iamtest.DirectoryUser(adminA, 1001, "admin", 1)
	admin.IsTenantAdmin = true
	e.dir.PutUser(admin)
	e.net.set(func(r *http.Request) error {
		q := r.URL.Query()
		q.Del("admins_only")
		r.URL.RawQuery = q.Encode()
		return nil
	}, nil)
	if _, err = s.SyncOnce(ctx, false); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids(), []string{adminA}) {
		t.Fatalf("accounts that are no administrators reached the mirror: %v", ids())
	}
}

// adminStore is the Store of a system that mirrors administrators only: it
// has tables for tenants and accounts and takes the department methods from
// iamdir.NoDepartments.
type adminStore struct {
	iamdir.NoDepartments
	tenantsAndUsers
}

// tenantsAndUsers is a Store without the department methods.
type tenantsAndUsers interface {
	LoadState(context.Context) (iamdir.State, error)
	SaveState(context.Context, iamdir.State) error
	SaveTenants(context.Context, []iamdir.Tenant) error
	SaveUsers(context.Context, []iamdir.User) error
	TenantIDs(context.Context) ([]int64, error)
	UserIDs(context.Context) ([]string, error)
	DeleteTenants(context.Context, []int64) error
	DeleteUsers(context.Context, []string) error
	CountEffectiveUsers(context.Context) (int, error)
}

func TestSyncContact(t *testing.T) {
	// The grant covers contact data and the system wants it.
	with := newEnv(t, iamdir.ScopeTenantsRead, iamdir.ScopeDepartmentsRead, iamdir.ScopeUsersRead, iamdir.ScopeUsersContact)
	with.seed()
	store := iamtest.NewDirectoryStore()
	res, err := with.syncer(store, iamdir.SyncOptions{WithContact: true}).SyncOnce(ctx, true)
	if err != nil || res.ContactMissing {
		t.Fatalf("with contact: %+v, %v", res, err)
	}
	if wang, _ := store.User(wangID); wang.Email != "wx@one.example.test" || !wang.EmailVerified || wang.Mobile != "13800000000" || !wang.HasContact {
		t.Fatalf("contact fields in the mirror: %+v", wang)
	}
	// The grant covers it, the system does not want it: it is not stored.
	store = iamtest.NewDirectoryStore()
	s := with.syncer(store, iamdir.SyncOptions{})
	if _, err = s.SyncOnce(ctx, true); err != nil {
		t.Fatal(err)
	}
	if wang, _ := store.User(wangID); wang.Email != "" || wang.Mobile != "" || wang.EmailVerified || wang.HasContact {
		t.Fatalf("contact fields stored without WithContact: %+v", wang)
	}
	if u, err := s.EnsureUser(ctx, wangID); err != nil || u.Email != "" || u.Mobile != "" {
		t.Fatalf("EnsureUser without WithContact: %+v, %v", u, err)
	}
	// The system wants it, the grant does not cover it: said in the result.
	without := newEnv(t)
	without.seed()
	store = iamtest.NewDirectoryStore()
	if res, err = without.syncer(store, iamdir.SyncOptions{WithContact: true}).SyncOnce(ctx, true); err != nil || !res.ContactMissing {
		t.Fatalf("WithContact without the permission: %+v, %v", res, err)
	}
}

func TestEnsureUser(t *testing.T) {
	e := newEnv(t)
	e.seed()
	store := iamtest.NewDirectoryStore()
	s := e.syncer(store, iamdir.SyncOptions{})

	// The mirror is empty: the account and its tenant are fetched.
	u, err := s.EnsureUser(ctx, wangID)
	if err != nil || u.ID != wangID || u.TenantID != 1001 || !u.Effective() {
		t.Fatalf("EnsureUser: %+v, %v", u, err)
	}
	if got, ok := store.User(wangID); !ok || !slices.Equal(got.DepartmentIDs, []int64{12, 5}) {
		t.Fatalf("the account was not stored: %+v", got)
	}
	if tenant, ok := store.Tenant(1001); !ok || tenant.LoginDomain != "one.example.test" {
		t.Fatalf("the tenant of the account was not stored: %+v", tenant)
	}
	if _, ok := store.Tenant(1002); ok {
		t.Fatal("only the tenant of the account is fetched")
	}
	// The tenant is known now: one request for the next account.
	before := e.iss.Requests(iamtest.PathDirectory + "/tenants")
	if _, err = s.EnsureUser(ctx, liID); err != nil || e.iss.Requests(iamtest.PathDirectory+"/tenants") != before {
		t.Fatalf("second account of a known tenant: %v", err)
	}

	// The latest state wins: dismissed, disabled.
	admin := iamtest.DirectoryUser(liID, 1001, "li", 12)
	admin.IsTenantAdmin = true
	e.dir.PutUser(admin)
	if u, err = s.EnsureUser(ctx, liID); err != nil || !u.IsTenantAdmin {
		t.Fatalf("appointed: %+v, %v", u, err)
	}
	admin.IsTenantAdmin, admin.Status, admin.UpdatedAt = false, iamdir.StatusDisabled, time.Time{}
	e.dir.PutUser(admin)
	if u, err = s.EnsureUser(ctx, liID); err != nil || u.IsTenantAdmin || u.Effective() {
		t.Fatalf("dismissed and disabled: %+v, %v", u, err)
	}
	if got, _ := store.User(liID); got.IsTenantAdmin || got.Status != iamdir.StatusDisabled {
		t.Fatalf("the mirror kept the old state: %+v", got)
	}

	// Unknown accounts and platform accounts are not in the directory.
	if u, err = s.EnsureUser(ctx, "c0000000-0000-4000-8000-0000000000ff"); u != nil || !errors.Is(err, iamdir.ErrNotFound) {
		t.Fatalf("unknown account: %+v, %v", u, err)
	}
	// A deleted account is not found, and leaves the mirror.
	e.dir.DeleteUser(wangID)
	if u, err = s.EnsureUser(ctx, wangID); u != nil || !errors.Is(err, iamdir.ErrNotFound) {
		t.Fatalf("deleted account: %+v, %v", u, err)
	}
	if _, ok := store.User(wangID); ok {
		t.Fatal("the deleted account is still in the mirror")
	}
	// A failure of IAM is not "not found", and changes nothing.
	e.iss.Fail(iamtest.PathDirectory+"/users/"+liID, iamtest.Fault{Status: http.StatusServiceUnavailable, Error: "UNAVAILABLE"})
	if u, err = s.EnsureUser(ctx, liID); u != nil || err == nil || errors.Is(err, iamdir.ErrNotFound) {
		t.Fatalf("IAM unavailable: %+v, %v", u, err)
	}
	if _, ok := store.User(liID); !ok {
		t.Fatal("a failed lookup removed the account from the mirror")
	}

	// AdminsOnly: an employee is answered but not stored, and an
	// administrator who was dismissed leaves the mirror.
	adminsStore := iamtest.NewDirectoryStore()
	admins := e.syncer(adminsStore, iamdir.SyncOptions{AdminsOnly: true})
	if u, err = admins.EnsureUser(ctx, zhaoID); err != nil || u.ID != zhaoID || u.IsTenantAdmin {
		t.Fatalf("AdminsOnly, an employee: %+v, %v", u, err)
	}
	if len(adminsStore.Users()) != 0 {
		t.Fatal("AdminsOnly stored an account that is no administrator")
	}
	if u, err = admins.EnsureUser(ctx, adminA); err != nil || !u.IsTenantAdmin {
		t.Fatalf("AdminsOnly, an administrator: %+v, %v", u, err)
	}
	if _, ok := adminsStore.User(adminA); !ok {
		t.Fatal("AdminsOnly did not store the administrator")
	}
	e.dir.PutUser(iamtest.DirectoryUser(adminA, 1001, "admin", 1))
	if u, err = admins.EnsureUser(ctx, adminA); err != nil || u.IsTenantAdmin {
		t.Fatalf("AdminsOnly, dismissed: %+v, %v", u, err)
	}
	if _, ok := adminsStore.User(adminA); ok {
		t.Fatal("AdminsOnly kept a dismissed administrator")
	}
}

// lockedStore is a Store of a system with several replicas.
type lockedStore struct {
	*iamtest.DirectoryStore
	mu       sync.Mutex
	held     bool
	unlocked int
}

func (l *lockedStore) TryLock(context.Context) (func(), bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held {
		return nil, false, nil
	}
	l.held = true
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.held = false
		l.unlocked++
	}, true, nil
}

func TestSyncLock(t *testing.T) {
	e := newEnv(t)
	e.seed()
	store := &lockedStore{DirectoryStore: iamtest.NewDirectoryStore()}
	s := e.syncer(store, iamdir.SyncOptions{})
	// Another replica is synchronising.
	store.held = true
	res, err := s.SyncOnce(ctx, true)
	if err != nil || !res.Skipped || res.Users != 0 || len(store.Users()) != 0 {
		t.Fatalf("round while another replica holds the lock: %+v, %v", res, err)
	}
	if n := e.iss.Requests(iamtest.PathDirectory + "/users"); n != 0 {
		t.Fatalf("a skipped round asked IAM %d times", n)
	}
	// The lock is free: the round runs and gives it back, also on failure.
	store.held = false
	if res, err = s.SyncOnce(ctx, true); err != nil || res.Skipped || res.Users != 5 || store.unlocked != 1 || store.held {
		t.Fatalf("round with the lock: %+v, %v", res, err)
	}
	store.FailNext("LoadState", errors.New("database gone"))
	if _, err = s.SyncOnce(ctx, false); err == nil || store.held || store.unlocked != 2 {
		t.Fatalf("a failed round must release the lock: %v", err)
	}
}

// Run: a full round first, incremental rounds every Interval, a full round
// again after FullEvery, and failures do not stop it.
func TestRun(t *testing.T) {
	e := newEnv(t)
	e.seed()
	store := iamtest.NewDirectoryStore()
	var results []iamdir.SyncResult
	s := e.syncer(store, iamdir.SyncOptions{Interval: 2 * time.Minute, OnSynced: func(_ context.Context, r iamdir.SyncResult) { results = append(results, r) }})
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	round := 0
	s.SetSleep(func(_ context.Context, d time.Duration) error {
		if d != 2*time.Minute {
			t.Errorf("waited %v between rounds", d)
		}
		round++
		switch round {
		case 1:
			e.dir.DeleteUser(zhaoID)
		case 2:
			// IAM is unreachable for one round.
			e.iss.SetDown(true)
		case 3:
			e.iss.SetDown(false)
			e.dir.PurgeUser(liID)
		case 4:
			// A day later the reconciliation is due again.
			e.clock.Advance(24 * time.Hour)
		case 5:
			cancel()
			return runCtx.Err()
		}
		e.clock.Advance(d)
		return nil
	})
	if err := s.Run(runCtx); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("successful rounds: %+v", results)
	}
	if !results[0].Full || results[0].Users != 5 {
		t.Fatalf("the first round must be a full one: %+v", results[0])
	}
	if results[1].Full || results[1].DeletedUsers != 1 {
		t.Fatalf("second round: %+v", results[1])
	}
	// Round three failed; round four is incremental and does not see the
	// purged account; round five is the daily reconciliation and does.
	if results[2].Full || results[2].DeletedUsers != 0 {
		t.Fatalf("round after the failure: %+v", results[2])
	}
	if !results[3].Full || results[3].DeletedUsers != 1 {
		t.Fatalf("the reconciliation a day later: %+v", results[3])
	}
	if _, ok := store.User(liID); ok {
		t.Fatal("the reconciliation did not remove the purged account")
	}
}

// Run with a first reconciliation that is refused: the changes still come
// in, and the reconciliation is not retried every minute.
func TestRunAfterRefusedReconciliation(t *testing.T) {
	e := newEnv(t)
	e.dir.PutTenant(iamdir.Tenant{ID: 1001, Name: "Example One", LoginDomain: "one.example.test"})
	store := iamtest.NewDirectoryStore()
	// The mirror knows six accounts that IAM does not list.
	var known []iamdir.User
	for i := 0; i < 6; i++ {
		known = append(known, iamtest.DirectoryUser(fmt.Sprintf("d0000000-0000-4000-8000-%012d", i), 1001, fmt.Sprint("user", i)))
	}
	if err := store.SaveUsers(ctx, known); err != nil {
		t.Fatal(err)
	}
	s := e.syncer(store, iamdir.SyncOptions{})
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	round := 0
	s.SetSleep(func(_ context.Context, d time.Duration) error {
		if round++; round == 4 {
			cancel()
			return runCtx.Err()
		}
		e.clock.Advance(d)
		return nil
	})
	if err := s.Run(runCtx); err != nil {
		t.Fatal(err)
	}
	if len(store.Users()) != 6 {
		t.Fatalf("a refused reconciliation deleted accounts: %d left", len(store.Users()))
	}
	if _, ok := store.Tenant(1001); !ok {
		t.Fatal("the incremental round after the refused reconciliation did not run")
	}
	if st := store.State(); !st.LastFullAt.IsZero() || st.LastSuccessAt.IsZero() {
		t.Fatalf("state: %+v", st)
	}
	// Four rounds, but the full listing of accounts was tried only once:
	// one full attempt (no updated_since) and four incremental ones.
	if n := e.iss.Requests(iamtest.PathDirectory + "/users"); n != 5 {
		t.Fatalf("%d listings of accounts in four rounds, want 5", n)
	}
}
