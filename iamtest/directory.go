package iamtest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nixuw/iam-go-sdk/iamdir"
)

// The fake Directory API of the issuer.
const (
	// PathDirectory is the path prefix of the Directory API. The endpoints
	// are PathDirectory + "/tenants", "/departments", "/users" and
	// "/users/{id}"; use them with Issuer.Fail and Issuer.Requests.
	PathDirectory = "/api/directory/v1"
	// DirectoryResource is the resource identifier of the fake directory
	// service: the audience its tokens must have.
	DirectoryResource = "urn:iam:app:directory"
)

// Directory is the enterprise directory of the fake issuer: tenants,
// departments and accounts, served under PathDirectory the way IAM serves
// them (system tokens for DirectoryResource, permission codes per endpoint,
// tombstones, updated_since, cursor paging, admins_only).
//
// A test fills it with PutTenant, PutDepartment and PutUser and changes it
// the same way; every change moves the row's UpdatedAt forward unless the
// test sets one. Platform accounts are never part of it.
type Directory struct {
	iss *Issuer

	mu       sync.Mutex
	tenants  map[int64]iamdir.Tenant
	depts    map[int64]iamdir.Department
	users    map[string]iamdir.User
	last     time.Time
	pageSize int
	maxPage  int
}

func newDirectory(i *Issuer) *Directory {
	return &Directory{
		iss: i, tenants: map[int64]iamdir.Tenant{}, depts: map[int64]iamdir.Department{}, users: map[string]iamdir.User{},
		pageSize: 100, maxPage: 500,
	}
}

// Directory returns the enterprise directory of the issuer. It starts
// empty.
func (i *Issuer) Directory() *Directory { return i.directory }

// Grant gives a service credential a system grant on the directory. Without
// permission codes it grants reading tenants, departments and accounts, but
// not the contact fields (iamdir.ScopeUsersContact).
func (d *Directory) Grant(clientID string, scopes ...string) {
	if len(scopes) == 0 {
		scopes = []string{iamdir.ScopeTenantsRead, iamdir.ScopeDepartmentsRead, iamdir.ScopeUsersRead}
	}
	d.iss.Grant(clientID, DirectoryResource, scopes...)
}

// SetPageSize sets the page size of account listings that name no limit,
// and the largest limit a request may name (IAM: 100 and its configured
// maximum).
func (d *Directory) SetPageSize(standard, maximum int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pageSize, d.maxPage = standard, maximum
}

// tick returns a moment later than every UpdatedAt handed out so far.
// d.mu must be held.
func (d *Directory) tick() time.Time {
	d.iss.mu.Lock()
	now := d.iss.now()
	d.iss.mu.Unlock()
	now = now.UTC().Truncate(time.Microsecond)
	if !now.After(d.last) {
		now = d.last.Add(time.Microsecond)
	}
	d.last = now
	return now
}

// PutTenant adds a tenant or replaces the one with the same ID, and returns
// what the directory now holds. An empty Status means active; a zero
// UpdatedAt means now.
func (d *Directory) PutTenant(t iamdir.Tenant) iamdir.Tenant {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t.Status == "" {
		t.Status = iamdir.StatusActive
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = d.tick()
	}
	d.tenants[t.ID] = t
	return t
}

// PutDepartment adds a department or replaces the one with the same ID, and
// returns what the directory now holds. An empty Path is built from the
// path of the parent, which must be there already (ParentID 0 is a root
// department); an empty Status means active, an empty Source local, a zero
// UpdatedAt now. A Path that is set is kept as it is, even when it is
// wrong. Replacing a deleted department brings it back.
func (d *Directory) PutDepartment(dep iamdir.Department) iamdir.Department {
	d.mu.Lock()
	defer d.mu.Unlock()
	if dep.Path == "" {
		parentPath := ""
		if dep.ParentID != 0 {
			parent, ok := d.depts[dep.ParentID]
			if !ok {
				panic(fmt.Sprintf("iamtest: department %d names the parent %d, which the directory does not have", dep.ID, dep.ParentID))
			}
			parentPath = parent.Path
		}
		dep.Path = iamdir.DeptPath(parentPath, dep.ID)
	}
	if dep.Status == "" {
		dep.Status = iamdir.StatusActive
	}
	if dep.Source == "" {
		dep.Source = "local"
	}
	if dep.UpdatedAt.IsZero() {
		dep.UpdatedAt = d.tick()
	}
	dep.ManagerUserIDs = slices.Clone(dep.ManagerUserIDs)
	d.depts[dep.ID] = dep
	return dep
}

// MoveDepartment puts a department under another parent (0 makes it a root
// department). As in IAM, the path and the UpdatedAt of the department and
// of every department below it change.
func (d *Directory) MoveDepartment(id, parentID int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	dep, ok := d.depts[id]
	if !ok {
		panic(fmt.Sprintf("iamtest: the directory has no department %d", id))
	}
	parentPath := ""
	if parentID != 0 {
		parent, ok := d.depts[parentID]
		if !ok || iamdir.InSubtree(dep.Path, parent.Path) {
			panic(fmt.Sprintf("iamtest: department %d cannot be moved under %d", id, parentID))
		}
		parentPath = parent.Path
	}
	oldPath, newPath := dep.Path, iamdir.DeptPath(parentPath, id)
	for otherID, other := range d.depts {
		if !iamdir.InSubtree(oldPath, other.Path) {
			continue
		}
		other.Path = newPath + strings.TrimPrefix(other.Path, oldPath)
		if otherID == id {
			other.ParentID = parentID
		}
		other.UpdatedAt = d.tick()
		d.depts[otherID] = other
	}
}

// DirectoryUser returns an account as most tests want it: active, allowed
// to sign in, maintained locally, a direct member of the given departments
// with the first one as its primary department. Change further fields
// (IsTenantAdmin, DisplayName, …) on the result and hand it to PutUser.
func DirectoryUser(id string, tenantID int64, username string, departmentIDs ...int64) iamdir.User {
	u := iamdir.User{
		ID: id, TenantID: tenantID, Username: username, DisplayName: username, Status: iamdir.StatusActive,
		LoginEnabled: true, DepartmentIDs: departmentIDs, Source: "local",
	}
	if len(departmentIDs) > 0 {
		u.PrimaryDepartmentID = departmentIDs[0]
	}
	return u
}

// PutUser adds an account or replaces the one with the same ID, and returns
// what the directory now holds. An empty Status means active, an empty
// Source local, a zero UpdatedAt now; the contact fields are served only to
// callers whose grant covers them. Replacing a deleted account brings it
// back. See DirectoryUser for the usual starting point.
func (d *Directory) PutUser(u iamdir.User) iamdir.User {
	d.mu.Lock()
	defer d.mu.Unlock()
	if u.Status == "" {
		u.Status = iamdir.StatusActive
	}
	if u.Source == "" {
		u.Source = "local"
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = d.tick()
	}
	u.DepartmentIDs = slices.Clone(u.DepartmentIDs)
	u.HasContact = false
	d.users[u.ID] = u
	return u
}

// DeleteUser deletes an account the way IAM does: a tombstone stays, which
// listings with include_deleted and the single lookup return.
func (d *Directory) DeleteUser(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	u, ok := d.users[id]
	if !ok {
		return
	}
	at := d.tick()
	u.Status, u.DeletedAt, u.UpdatedAt = iamdir.StatusDeleted, &at, at
	d.users[id] = u
}

// DeleteDepartment deletes a department the way IAM does: a tombstone
// stays, which listings with include_deleted return.
func (d *Directory) DeleteDepartment(id int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	dep, ok := d.depts[id]
	if !ok {
		return
	}
	at := d.tick()
	dep.Status, dep.DeletedAt, dep.UpdatedAt = iamdir.StatusDeleted, &at, at
	d.depts[id] = dep
}

// PurgeUser removes an account without a trace, tombstone included: what a
// mirror only notices in a full reconciliation.
func (d *Directory) PurgeUser(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.users, id)
}

// PurgeDepartment removes a department without a trace, tombstone included.
func (d *Directory) PurgeDepartment(id int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.depts, id)
}

// PurgeTenant removes a tenant without a trace. Its departments and
// accounts stay unless they are removed as well.
func (d *Directory) PurgeTenant(id int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.tenants, id)
}

// ---- HTTP -------------------------------------------------------------------

const directoryTime = "2006-01-02T15:04:05.000000Z"

func directoryError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":      map[string]any{"code": code, "message": message},
		"request_id": w.Header().Get("X-Request-ID"),
	})
}

// authorize checks the system token of a directory request and returns the
// permission codes it carries.
func (d *Directory) authorize(w http.ResponseWriter, r *http.Request, need string) ([]string, bool) {
	raw, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	d.iss.mu.Lock()
	claims, ok := d.iss.activeAccess(raw)
	d.iss.mu.Unlock()
	aud, _ := claims["aud"].(string)
	principal, _ := claims["principal_type"].(string)
	if !found || !ok || aud != DirectoryResource || principal != "service" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="directory", error="invalid_token"`)
		directoryError(w, http.StatusUnauthorized, "INVALID_TOKEN", "the access token is not valid for the directory")
		return nil, false
	}
	scope, _ := claims["scope"].(string)
	scopes := strings.Fields(scope)
	if !slices.Contains(scopes, need) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="directory", error="insufficient_scope", scope="`+need+`"`)
		directoryError(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "the access token lacks "+need)
		return nil, false
	}
	return scopes, true
}

func (d *Directory) serve(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, PathDirectory)
	if r.Method != http.MethodGet {
		directoryError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "the directory is read-only")
		return
	}
	switch {
	case path == "/tenants":
		d.listTenants(w, r)
	case path == "/departments":
		d.listDepartments(w, r)
	case path == "/users":
		d.listUsers(w, r)
	case strings.HasPrefix(path, "/users/") && !strings.Contains(path[len("/users/"):], "/"):
		d.getUser(w, r, path[len("/users/"):])
	default:
		directoryError(w, http.StatusNotFound, "NOT_FOUND", "no such directory endpoint")
	}
}

// directoryQuery holds the query parameters the listings share.
type directoryQuery struct {
	tenantID       int64
	since          time.Time
	includeDeleted bool
	statuses       []string
}

func parseDirectoryQuery(w http.ResponseWriter, r *http.Request, allowed ...string) (directoryQuery, bool) {
	var q directoryQuery
	invalid := func(field, why string) (directoryQuery, bool) {
		directoryError(w, http.StatusBadRequest, "INVALID_PARAMETER", field+": "+why)
		return q, false
	}
	values := r.URL.Query()
	for name := range values {
		if !slices.Contains(allowed, name) {
			return invalid(name, "is not a parameter of this endpoint")
		}
	}
	if v := values.Get("tenant_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 1 {
			return invalid("tenant_id", "must be a tenant ID")
		}
		q.tenantID = id
	}
	if v := values.Get("updated_since"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return invalid("updated_since", "must be an RFC 3339 time")
		}
		q.since = t
	}
	if v := values.Get("include_deleted"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return invalid("include_deleted", "must be true or false")
		}
		q.includeDeleted = b
	}
	if v := values.Get("status"); v != "" {
		q.statuses = strings.Split(v, ",")
	}
	return q, true
}

func writeDirectoryList(w http.ResponseWriter, data []map[string]any, limit, total int, next string) {
	if data == nil {
		data = []map[string]any{}
	}
	writeJSON(w, map[string]any{
		"data":       data,
		"page":       map[string]any{"limit": limit, "next_cursor": next, "total": total},
		"request_id": w.Header().Get("X-Request-ID"),
	})
}

func (d *Directory) listTenants(w http.ResponseWriter, r *http.Request) {
	if _, ok := d.authorize(w, r, iamdir.ScopeTenantsRead); !ok {
		return
	}
	q, ok := parseDirectoryQuery(w, r, "updated_since")
	if !ok {
		return
	}
	d.mu.Lock()
	var rows []iamdir.Tenant
	for _, t := range d.tenants {
		if !t.UpdatedAt.Before(q.since) {
			rows = append(rows, t)
		}
	}
	d.mu.Unlock()
	slices.SortFunc(rows, func(a, b iamdir.Tenant) int {
		if c := a.UpdatedAt.Compare(b.UpdatedAt); c != 0 {
			return c
		}
		return int(a.ID - b.ID)
	})
	data := make([]map[string]any, 0, len(rows))
	for _, t := range rows {
		data = append(data, map[string]any{
			"id": t.ID, "name": t.Name, "login_domain": t.LoginDomain, "status": t.Status,
			"updated_at": t.UpdatedAt.UTC().Format(directoryTime),
		})
	}
	writeDirectoryList(w, data, len(data), len(data), "")
}

func (d *Directory) listDepartments(w http.ResponseWriter, r *http.Request) {
	if _, ok := d.authorize(w, r, iamdir.ScopeDepartmentsRead); !ok {
		return
	}
	q, ok := parseDirectoryQuery(w, r, "tenant_id", "updated_since", "status", "include_deleted")
	if !ok {
		return
	}
	d.mu.Lock()
	var rows []iamdir.Department
	for _, dep := range d.depts {
		switch {
		case dep.UpdatedAt.Before(q.since), q.tenantID != 0 && dep.TenantID != q.tenantID:
			continue
		case dep.DeletedAt != nil && (!q.includeDeleted || len(q.statuses) > 0):
			continue
		case len(q.statuses) > 0 && !slices.Contains(q.statuses, dep.Status):
			continue
		}
		rows = append(rows, dep)
	}
	d.mu.Unlock()
	slices.SortFunc(rows, func(a, b iamdir.Department) int {
		if c := a.UpdatedAt.Compare(b.UpdatedAt); c != 0 {
			return c
		}
		return int(a.ID - b.ID)
	})
	data := make([]map[string]any, 0, len(rows))
	for _, dep := range rows {
		data = append(data, departmentJSON(dep))
	}
	writeDirectoryList(w, data, len(data), len(data), "")
}

func departmentJSON(dep iamdir.Department) map[string]any {
	if dep.DeletedAt != nil {
		// A tombstone says that the department is gone and little else.
		return map[string]any{
			"id": dep.ID, "tenant_id": dep.TenantID, "status": iamdir.StatusDeleted,
			"deleted_at": dep.DeletedAt.UTC().Format(directoryTime), "updated_at": dep.UpdatedAt.UTC().Format(directoryTime),
		}
	}
	managers := dep.ManagerUserIDs
	if managers == nil {
		managers = []string{}
	}
	out := map[string]any{
		"id": dep.ID, "tenant_id": dep.TenantID, "name": dep.Name, "parent_id": nil, "path": dep.Path,
		"manager_user_ids": managers, "status": dep.Status, "sort_order": dep.SortOrder, "source": dep.Source,
		"updated_at": dep.UpdatedAt.UTC().Format(directoryTime), "deleted_at": nil,
	}
	if dep.ParentID != 0 {
		out["parent_id"] = dep.ParentID
	}
	return out
}

func userJSON(u iamdir.User, contact bool) map[string]any {
	if u.DeletedAt != nil {
		return map[string]any{
			"id": u.ID, "tenant_id": u.TenantID, "status": iamdir.StatusDeleted,
			"deleted_at": u.DeletedAt.UTC().Format(directoryTime), "updated_at": u.UpdatedAt.UTC().Format(directoryTime),
		}
	}
	departments := u.DepartmentIDs
	if departments == nil {
		departments = []int64{}
	}
	out := map[string]any{
		"id": u.ID, "tenant_id": u.TenantID, "username": u.Username, "display_name": u.DisplayName,
		"employee_no": u.EmployeeNo, "position": u.Position, "status": u.Status,
		"is_tenant_admin": u.IsTenantAdmin, "login_enabled": u.LoginEnabled,
		"department_ids": departments, "primary_department_id": nil,
		"hired_at": nil, "resigned_at": nil, "source": u.Source,
		"updated_at": u.UpdatedAt.UTC().Format(directoryTime), "deleted_at": nil,
	}
	if u.PrimaryDepartmentID != 0 {
		out["primary_department_id"] = u.PrimaryDepartmentID
	}
	if u.HiredAt != "" {
		out["hired_at"] = u.HiredAt
	}
	if u.ResignedAt != "" {
		out["resigned_at"] = u.ResignedAt
	}
	if contact {
		out["email"], out["email_verified"], out["mobile"] = nil, u.EmailVerified, nil
		if u.Email != "" {
			out["email"] = u.Email
		}
		if u.Mobile != "" {
			out["mobile"] = u.Mobile
		}
	}
	return out
}

func (d *Directory) listUsers(w http.ResponseWriter, r *http.Request) {
	scopes, ok := d.authorize(w, r, iamdir.ScopeUsersRead)
	if !ok {
		return
	}
	q, ok := parseDirectoryQuery(w, r, "tenant_id", "updated_since", "cursor", "limit", "admins_only", "status", "include_deleted", "department_id")
	if !ok {
		return
	}
	invalid := func(field, why string) {
		directoryError(w, http.StatusBadRequest, "INVALID_PARAMETER", field+": "+why)
	}
	values := r.URL.Query()
	adminsOnly, departmentID := false, int64(0)
	if v := values.Get("admins_only"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			invalid("admins_only", "must be true or false")
			return
		}
		adminsOnly = b
	}
	if v := values.Get("department_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			invalid("department_id", "must be a department ID")
			return
		}
		departmentID = id
	}
	d.mu.Lock()
	limit, maximum := d.pageSize, d.maxPage
	d.mu.Unlock()
	if v := values.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maximum {
			invalid("limit", fmt.Sprintf("must be between 1 and %d", maximum))
			return
		}
		limit = n
	}
	var afterTime time.Time
	afterID := ""
	if v := values.Get("cursor"); v != "" {
		raw, err := base64.RawURLEncoding.DecodeString(v)
		micros, id, found := strings.Cut(string(raw), "|")
		n, perr := strconv.ParseInt(micros, 10, 64)
		if err != nil || !found || perr != nil || id == "" {
			directoryError(w, http.StatusBadRequest, "INVALID_CURSOR", "the cursor was not issued by this directory")
			return
		}
		afterTime, afterID = time.UnixMicro(n).UTC(), id
	}

	d.mu.Lock()
	var rows []iamdir.User
	for _, u := range d.users {
		switch {
		case u.UpdatedAt.Before(q.since), q.tenantID != 0 && u.TenantID != q.tenantID:
			continue
		case u.DeletedAt != nil && (!q.includeDeleted || len(q.statuses) > 0 || adminsOnly || departmentID != 0):
			continue
		case len(q.statuses) > 0 && !slices.Contains(q.statuses, u.Status):
			continue
		case adminsOnly && !u.IsTenantAdmin:
			continue
		case departmentID != 0 && !slices.Contains(u.DepartmentIDs, departmentID):
			continue
		}
		rows = append(rows, u)
	}
	d.mu.Unlock()
	slices.SortFunc(rows, func(a, b iamdir.User) int {
		if c := a.UpdatedAt.Compare(b.UpdatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	total := len(rows)
	if afterID != "" {
		rows = slices.DeleteFunc(rows, func(u iamdir.User) bool {
			c := u.UpdatedAt.Compare(afterTime)
			return c < 0 || (c == 0 && u.ID <= afterID)
		})
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(last.UpdatedAt.UnixMicro(), 10) + "|" + last.ID))
	}
	contact := slices.Contains(scopes, iamdir.ScopeUsersContact)
	data := make([]map[string]any, 0, len(rows))
	for _, u := range rows {
		data = append(data, userJSON(u, contact))
	}
	writeDirectoryList(w, data, limit, total, next)
}

func (d *Directory) getUser(w http.ResponseWriter, r *http.Request, id string) {
	scopes, ok := d.authorize(w, r, iamdir.ScopeUsersRead)
	if !ok {
		return
	}
	d.mu.Lock()
	u, found := d.users[id]
	d.mu.Unlock()
	if !found {
		// Also the answer for a platform account: the enterprise directory
		// does not contain them.
		directoryError(w, http.StatusNotFound, "NOT_FOUND", "no such account")
		return
	}
	writeJSON(w, map[string]any{
		"data":       userJSON(u, slices.Contains(scopes, iamdir.ScopeUsersContact)),
		"request_id": w.Header().Get("X-Request-ID"),
	})
}
