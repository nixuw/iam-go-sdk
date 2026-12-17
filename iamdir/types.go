package iamdir

import (
	"encoding/json"
	"time"
)

// Permission codes of the directory service. A system that mirrors the
// directory needs a system grant on it with ScopeTenantsRead, ScopeUsersRead
// and, unless it only mirrors administrators, ScopeDepartmentsRead;
// ScopeUsersContact adds the contact fields of accounts.
const (
	ScopeTenantsRead     = "directory.tenants.read"
	ScopeUsersRead       = "directory.users.read"
	ScopeUsersContact    = "directory.users.contact"
	ScopeDepartmentsRead = "directory.departments.read"
)

// Status values of tenants, departments and accounts.
const (
	// StatusActive is the regular state of a tenant, a department or an
	// account.
	StatusActive = "active"
	// StatusDisabled is a tenant, a department or an account switched off by
	// an administrator.
	StatusDisabled = "disabled"
	// StatusLocked is an account locked for a while after too many failed
	// sign-ins. It is temporary and takes no grant away.
	StatusLocked = "locked"
	// StatusResigned is an account of an employee who has left.
	StatusResigned = "resigned"
	// StatusDeleted is the status of a tombstone.
	StatusDeleted = "deleted"
)

// Tenant is an enterprise. Its ID is assigned by IAM, starts at 1001 and is
// never 0 or 1; name and login domain may change, the ID never does.
type Tenant struct {
	// ID is the tenant ID, greater than 1.
	ID int64 `json:"id"`
	// Name is the display name.
	Name string `json:"name"`
	// LoginDomain is the suffix of the tenant's login names, lower case and
	// unique among all tenants.
	LoginDomain string `json:"login_domain"`
	// Status is StatusActive or StatusDisabled.
	Status string `json:"status"`
	// UpdatedAt moves forward whenever the name, the login domain or the
	// status changes.
	UpdatedAt time.Time `json:"updated_at"`
}

// Active reports whether the tenant is enabled.
func (t *Tenant) Active() bool { return t != nil && t.Status == StatusActive }

// Department is a department of a tenant.
type Department struct {
	// ID is the department ID.
	ID int64 `json:"id"`
	// TenantID is the tenant the department belongs to.
	TenantID int64 `json:"tenant_id"`
	// Name is the display name.
	Name string `json:"name"`
	// ParentID is the department above; 0 for a root department.
	ParentID int64 `json:"parent_id"`
	// Path is the chain of IDs from the root to this department, with a
	// slash at both ends: "/1/3/12/". See PathIDs and InSubtree.
	Path string `json:"path"`
	// ManagerUserIDs are the accounts in charge; the first is the principal
	// one.
	ManagerUserIDs []string `json:"manager_user_ids"`
	// Status is StatusActive or StatusDisabled.
	Status string `json:"status"`
	// SortOrder orders the departments under one parent.
	SortOrder int `json:"sort_order"`
	// Source is where the department is maintained: dingtalk, local or
	// import.
	Source string `json:"source"`
	// UpdatedAt moves forward on every change, including a move, which
	// changes the path of every department below as well.
	UpdatedAt time.Time `json:"updated_at"`
	// DeletedAt is set on a tombstone: the department no longer exists.
	DeletedAt *time.Time `json:"deleted_at"`
}

// Deleted reports whether the row is a tombstone.
func (d *Department) Deleted() bool {
	return d != nil && (d.DeletedAt != nil || d.Status == StatusDeleted)
}

// User is an account of a tenant. Platform accounts are not part of the
// directory.
type User struct {
	// ID is the IAM account ID: the sub claim of the account's tokens.
	ID string `json:"id"`
	// TenantID is the tenant the account belongs to.
	TenantID int64 `json:"tenant_id"`
	// Username is the login name without the login domain, unique within
	// the tenant.
	Username string `json:"username"`
	// DisplayName is the person's name.
	DisplayName string `json:"display_name"`
	// EmployeeNo and Position are the employee number and the job title;
	// empty when IAM has none.
	EmployeeNo string `json:"employee_no"`
	Position   string `json:"position"`
	// Status is StatusActive, StatusDisabled, StatusLocked or
	// StatusResigned. See Effective.
	Status string `json:"status"`
	// IsTenantAdmin says whether the account is an administrator of its
	// tenant right now.
	IsTenantAdmin bool `json:"is_tenant_admin"`
	// LoginEnabled says whether IAM lets the account sign in at all.
	LoginEnabled bool `json:"login_enabled"`
	// DepartmentIDs are the departments the account is a direct member of.
	DepartmentIDs []int64 `json:"department_ids"`
	// PrimaryDepartmentID is the one of them shown by default; 0 when the
	// account is in no department.
	PrimaryDepartmentID int64 `json:"primary_department_id"`
	// HiredAt and ResignedAt are dates (YYYY-MM-DD); empty when unknown.
	HiredAt    string `json:"hired_at"`
	ResignedAt string `json:"resigned_at"`
	// Source is where the account is maintained: dingtalk, local or import.
	Source string `json:"source"`
	// UpdatedAt moves forward whenever anything of the account changes that
	// the directory shows, including its departments, its primary
	// department, its status and whether it is a tenant administrator.
	UpdatedAt time.Time `json:"updated_at"`
	// DeletedAt is set on a tombstone: the account no longer exists. A
	// tombstone carries the ID and little else.
	DeletedAt *time.Time `json:"deleted_at"`

	// Email, EmailVerified and Mobile are only there when the caller's grant
	// includes ScopeUsersContact; HasContact says whether IAM sent them.
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Mobile        string `json:"mobile"`
	HasContact    bool   `json:"-"`
}

// UnmarshalJSON decodes a directory account and records whether the contact
// fields were part of it.
func (u *User) UnmarshalJSON(data []byte) error {
	type plain User
	var probe struct {
		Email  json.RawMessage `json:"email"`
		Mobile json.RawMessage `json:"mobile"`
	}
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	*u = User(p)
	// The keys count, not the values: an account without an email address
	// still has "email": null when the grant covers contact data.
	u.HasContact = probe.Email != nil || probe.Mobile != nil
	return nil
}

// Deleted reports whether the row is a tombstone.
func (u *User) Deleted() bool {
	return u != nil && (u.DeletedAt != nil || u.Status == StatusDeleted)
}

// Effective reports whether the account counts as an employee of its tenant
// right now, as far as the account itself goes: it exists and its status is
// active or locked (a lock after failed sign-ins is temporary and takes no
// grant away). Disabled and resigned accounts are not effective. The tenant
// must be active as well; that is for the caller to check against its list
// of tenants.
func (u *User) Effective() bool {
	return u != nil && !u.Deleted() && (u.Status == StatusActive || u.Status == StatusLocked)
}
