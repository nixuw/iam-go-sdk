package main

import (
	"context"
	"sync"

	"github.com/nixuw/iam-go-sdk/iamdir"
)

// memoryStore is the mirror of the example. A real system implements
// iamdir.Store with its own tables instead: one for tenants, one for
// departments, one for accounts with their department memberships, and one
// row for the state. Deleted rows are removed here; a system that keeps
// history marks them instead.
type memoryStore struct {
	mu          sync.Mutex
	state       iamdir.State
	tenants     map[int64]iamdir.Tenant
	departments map[int64]iamdir.Department
	users       map[string]iamdir.User
}

func newMemoryStore() *memoryStore {
	return &memoryStore{tenants: map[int64]iamdir.Tenant{}, departments: map[int64]iamdir.Department{}, users: map[string]iamdir.User{}}
}

func (s *memoryStore) LoadState(context.Context) (iamdir.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state, nil
}

func (s *memoryStore) SaveState(_ context.Context, st iamdir.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = st
	return nil
}

func (s *memoryStore) SaveTenants(_ context.Context, tenants []iamdir.Tenant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range tenants {
		s.tenants[t.ID] = t
	}
	return nil
}

func (s *memoryStore) SaveDepartments(_ context.Context, departments []iamdir.Department) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range departments {
		s.departments[d.ID] = d
	}
	return nil
}

func (s *memoryStore) SaveUsers(_ context.Context, users []iamdir.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range users {
		s.users[u.ID] = u
	}
	return nil
}

func (s *memoryStore) TenantIDs(context.Context) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]int64, 0, len(s.tenants))
	for id := range s.tenants {
		ids = append(ids, id)
	}
	return ids, nil
}

func (s *memoryStore) DepartmentIDs(context.Context) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]int64, 0, len(s.departments))
	for id := range s.departments {
		ids = append(ids, id)
	}
	return ids, nil
}

func (s *memoryStore) UserIDs(context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.users))
	for id := range s.users {
		ids = append(ids, id)
	}
	return ids, nil
}

func (s *memoryStore) DeleteTenants(_ context.Context, ids []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		delete(s.tenants, id)
	}
	return nil
}

func (s *memoryStore) DeleteDepartments(_ context.Context, ids []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		delete(s.departments, id)
	}
	return nil
}

func (s *memoryStore) DeleteUsers(_ context.Context, ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		delete(s.users, id)
	}
	return nil
}

func (s *memoryStore) CountEffectiveUsers(context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, u := range s.users {
		if u.Effective() {
			n++
		}
	}
	return n, nil
}

// inDepartment reports whether the account is in the department or in any
// department below it: the one rule for "this department and below".
func (s *memoryStore) inDepartment(userID string, departmentID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	var paths []string
	for _, id := range s.users[userID].DepartmentIDs {
		paths = append(paths, s.departments[id].Path)
	}
	for _, id := range iamdir.AncestorsOf(paths) {
		if id == departmentID {
			return true
		}
	}
	return false
}
