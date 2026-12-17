package iamtest

import (
	"context"
	"slices"
	"sync"

	"github.com/nixuw/iam-go-sdk/iamdir"
)

// DirectoryStore is an iamdir.Store that keeps the mirror in memory, for
// tests that need a synchronised directory but no database. It follows the
// rules of iamdir.Store the way a real implementation must: saving brings a
// deleted row back, deleting is idempotent, deleted rows are not reported.
type DirectoryStore struct {
	mu      sync.Mutex
	state   iamdir.State
	tenants map[int64]iamdir.Tenant
	depts   map[int64]iamdir.Department
	users   map[string]iamdir.User
	// The IDs marked as deleted.
	goneTenants map[int64]bool
	goneDepts   map[int64]bool
	goneUsers   map[string]bool
	failures    map[string][]error
	calls       map[string]int
}

var _ iamdir.Store = (*DirectoryStore)(nil)

// NewDirectoryStore returns an empty mirror.
func NewDirectoryStore() *DirectoryStore {
	return &DirectoryStore{
		tenants: map[int64]iamdir.Tenant{}, depts: map[int64]iamdir.Department{}, users: map[string]iamdir.User{},
		goneTenants: map[int64]bool{}, goneDepts: map[int64]bool{}, goneUsers: map[string]bool{},
		failures: map[string][]error{}, calls: map[string]int{},
	}
}

// FailNext makes the next call of the named Store method ("SaveUsers",
// "DeleteUsers", "SaveState", …) return err without doing anything. Several
// calls queue up.
func (s *DirectoryStore) FailNext(method string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures[method] = append(s.failures[method], err)
}

// Calls returns how often the named Store method has been called.
func (s *DirectoryStore) Calls(method string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[method]
}

// enter counts a call and returns the failure queued for it. s.mu must be
// held.
func (s *DirectoryStore) enter(method string) error {
	s.calls[method]++
	if queue := s.failures[method]; len(queue) > 0 {
		s.failures[method] = queue[1:]
		return queue[0]
	}
	return nil
}

// LoadState implements iamdir.Store.
func (s *DirectoryStore) LoadState(context.Context) (iamdir.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("LoadState"); err != nil {
		return iamdir.State{}, err
	}
	return s.state, nil
}

// SaveState implements iamdir.Store.
func (s *DirectoryStore) SaveState(_ context.Context, st iamdir.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("SaveState"); err != nil {
		return err
	}
	s.state = st
	return nil
}

// SaveTenants implements iamdir.Store.
func (s *DirectoryStore) SaveTenants(_ context.Context, tenants []iamdir.Tenant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("SaveTenants"); err != nil {
		return err
	}
	for _, t := range tenants {
		s.tenants[t.ID] = t
		delete(s.goneTenants, t.ID)
	}
	return nil
}

// SaveDepartments implements iamdir.Store.
func (s *DirectoryStore) SaveDepartments(_ context.Context, departments []iamdir.Department) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("SaveDepartments"); err != nil {
		return err
	}
	for _, d := range departments {
		d.ManagerUserIDs = slices.Clone(d.ManagerUserIDs)
		s.depts[d.ID] = d
		delete(s.goneDepts, d.ID)
	}
	return nil
}

// SaveUsers implements iamdir.Store.
func (s *DirectoryStore) SaveUsers(_ context.Context, users []iamdir.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("SaveUsers"); err != nil {
		return err
	}
	for _, u := range users {
		u.DepartmentIDs = slices.Clone(u.DepartmentIDs)
		s.users[u.ID] = u
		delete(s.goneUsers, u.ID)
	}
	return nil
}

// TenantIDs implements iamdir.Store.
func (s *DirectoryStore) TenantIDs(context.Context) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("TenantIDs"); err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(s.tenants))
	for id := range s.tenants {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

// DepartmentIDs implements iamdir.Store.
func (s *DirectoryStore) DepartmentIDs(context.Context) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("DepartmentIDs"); err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(s.depts))
	for id := range s.depts {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

// UserIDs implements iamdir.Store.
func (s *DirectoryStore) UserIDs(context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("UserIDs"); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(s.users))
	for id := range s.users {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

// DeleteTenants implements iamdir.Store.
func (s *DirectoryStore) DeleteTenants(_ context.Context, ids []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("DeleteTenants"); err != nil {
		return err
	}
	for _, id := range ids {
		if _, ok := s.tenants[id]; ok {
			delete(s.tenants, id)
			s.goneTenants[id] = true
		}
	}
	return nil
}

// DeleteDepartments implements iamdir.Store.
func (s *DirectoryStore) DeleteDepartments(_ context.Context, ids []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("DeleteDepartments"); err != nil {
		return err
	}
	for _, id := range ids {
		if _, ok := s.depts[id]; ok {
			delete(s.depts, id)
			s.goneDepts[id] = true
		}
	}
	return nil
}

// DeleteUsers implements iamdir.Store.
func (s *DirectoryStore) DeleteUsers(_ context.Context, ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("DeleteUsers"); err != nil {
		return err
	}
	for _, id := range ids {
		if _, ok := s.users[id]; ok {
			delete(s.users, id)
			s.goneUsers[id] = true
		}
	}
	return nil
}

// CountEffectiveUsers implements iamdir.Store.
func (s *DirectoryStore) CountEffectiveUsers(context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter("CountEffectiveUsers"); err != nil {
		return 0, err
	}
	n := 0
	for _, u := range s.users {
		if u.Effective() {
			n++
		}
	}
	return n, nil
}

// State returns the synchronisation state saved last.
func (s *DirectoryStore) State() iamdir.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// Tenant returns a tenant of the mirror; ok is false when the mirror does
// not have it or has it marked as deleted.
func (s *DirectoryStore) Tenant(id int64) (t iamdir.Tenant, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok = s.tenants[id]
	return t, ok
}

// Department returns a department of the mirror; ok is false when the
// mirror does not have it or has it marked as deleted.
func (s *DirectoryStore) Department(id int64) (d iamdir.Department, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok = s.depts[id]
	return d, ok
}

// User returns an account of the mirror; ok is false when the mirror does
// not have it or has it marked as deleted.
func (s *DirectoryStore) User(id string) (u iamdir.User, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok = s.users[id]
	return u, ok
}

// Users returns the accounts of the mirror that are not marked as deleted,
// ordered by ID.
func (s *DirectoryStore) Users() []iamdir.User {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]iamdir.User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, u)
	}
	slices.SortFunc(out, func(a, b iamdir.User) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out
}

// Deleted returns the IDs the mirror has marked as deleted, each list in
// ascending order.
func (s *DirectoryStore) Deleted() (tenants, departments []int64, users []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.goneTenants {
		tenants = append(tenants, id)
	}
	for id := range s.goneDepts {
		departments = append(departments, id)
	}
	for id := range s.goneUsers {
		users = append(users, id)
	}
	slices.Sort(tenants)
	slices.Sort(departments)
	slices.Sort(users)
	return tenants, departments, users
}
