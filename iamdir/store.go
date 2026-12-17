package iamdir

import (
	"context"
	"time"
)

// State is what a Syncer remembers between rounds. A Store keeps it as one
// row; the zero State is that of a mirror that never synchronised.
type State struct {
	// TenantsSince, DepartmentsSince and UsersSince are the watermarks of
	// the incremental pull: the latest updated_at seen so far.
	TenantsSince     time.Time
	DepartmentsSince time.Time
	UsersSince       time.Time
	// LastFullAt is when the last full reconciliation succeeded.
	LastFullAt time.Time
	// LastSuccessAt is when the last round of any kind succeeded. A system
	// can show it, and alert when it is long ago.
	LastSuccessAt time.Time
}

// Store is the mirror of the directory in the tables of one system. The
// Syncer decides what to write and what to mark as deleted; the Store only
// carries it out.
//
// The rules for an implementation:
//
//   - Save methods insert or update by ID. They only ever receive rows that
//     exist in IAM (no tombstones). A row that was marked deleted and is
//     saved again exists again.
//   - Delete methods mark rows as deleted, or remove them, as the system
//     prefers, as long as the ID methods and CountEffectiveUsers no longer
//     report them. Deleting an ID that is unknown or already deleted is not
//     an error.
//   - Every method may be called again with the same arguments after a
//     failure; the result must be the same.
//   - Times are instants: store them in UTC with microseconds.
//
// The mirror is read-only data of IAM: a system writes these tables through
// its Store and nowhere else.
type Store interface {
	// LoadState returns the State saved last; the zero State when there is
	// none yet.
	LoadState(ctx context.Context) (State, error)
	// SaveState replaces the State.
	SaveState(ctx context.Context, st State) error

	// SaveTenants inserts or updates tenants by ID.
	SaveTenants(ctx context.Context, tenants []Tenant) error
	// SaveDepartments inserts or updates departments by ID. Parents come
	// before their children.
	SaveDepartments(ctx context.Context, departments []Department) error
	// SaveUsers inserts or updates accounts by ID, with their department
	// memberships: the accounts' DepartmentIDs replace what was stored.
	SaveUsers(ctx context.Context, users []User) error

	// TenantIDs returns the IDs of all tenants that are not marked deleted.
	TenantIDs(ctx context.Context) ([]int64, error)
	// DepartmentIDs returns the IDs of all departments that are not marked
	// deleted.
	DepartmentIDs(ctx context.Context) ([]int64, error)
	// UserIDs returns the IDs of all accounts that are not marked deleted.
	UserIDs(ctx context.Context) ([]string, error)

	// DeleteTenants marks tenants as deleted. It is called for tenants that
	// a complete listing of IAM no longer contains.
	DeleteTenants(ctx context.Context, ids []int64) error
	// DeleteDepartments marks departments as deleted. It is called for
	// tombstones and for departments that a complete listing of IAM no
	// longer contains.
	DeleteDepartments(ctx context.Context, ids []int64) error
	// DeleteUsers marks accounts as deleted. It is called for tombstones
	// and for accounts that a complete listing of IAM no longer contains;
	// with SyncOptions.AdminsOnly that includes accounts that are no longer
	// administrators of their tenant.
	DeleteUsers(ctx context.Context, ids []string) error

	// CountEffectiveUsers returns how many accounts are not marked deleted
	// and have the status active or locked (see User.Effective). The Syncer
	// compares it with a new listing before it deletes anything.
	CountEffectiveUsers(ctx context.Context) (int, error)
}

// Locker is implemented by the Store of a system that runs several replicas
// against one database, so that only one of them synchronises at a time (in
// MySQL: GET_LOCK on a connection held until unlock). A Store without it is
// synchronised without mutual exclusion, which is correct but wasteful.
type Locker interface {
	// TryLock takes the lock without waiting. ok is false when another
	// replica holds it; unlock releases it and is only called when ok is
	// true.
	TryLock(ctx context.Context) (unlock func(), ok bool, err error)
}

// NoDepartments provides the department methods of Store for a system that
// mirrors no departments (SyncOptions.AdminsOnly): embed it in the Store.
// It stores nothing and reports no departments.
type NoDepartments struct{}

// SaveDepartments does nothing.
func (NoDepartments) SaveDepartments(context.Context, []Department) error { return nil }

// DepartmentIDs reports no departments.
func (NoDepartments) DepartmentIDs(context.Context) ([]int64, error) { return nil, nil }

// DeleteDepartments does nothing.
func (NoDepartments) DeleteDepartments(context.Context, []int64) error { return nil }
