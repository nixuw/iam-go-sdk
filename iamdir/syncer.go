package iamdir

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// ErrUnsafeSync reports that a round was abandoned before it wrote
// anything, because what IAM returned would have removed most of the
// mirror: no tenants, departments or accounts at all where there were some,
// or fewer than half of the effective accounts. This is what a broken
// upstream synchronisation looks like, and the mirror is better left as it
// is. When the change is real, Syncer.ForceFull applies it.
var ErrUnsafeSync = errors.New("iamdir: the directory shrank too much to be applied automatically")

// SyncOptions configures a Syncer.
type SyncOptions struct {
	// Interval is the time between incremental rounds, between one and five
	// minutes. The default is one minute; values outside the range are
	// moved into it.
	Interval time.Duration
	// FullEvery is the time between full reconciliations. The default, and
	// the maximum, is 24 hours.
	FullEvery time.Duration
	// AdminsOnly mirrors only the tenants and the administrators of each
	// tenant, and no departments: for a system that needs to know who may
	// manage a tenant and nothing else about its people. Every round reads
	// the complete list of administrators, so an account that is no longer
	// an administrator leaves the mirror within one Interval.
	AdminsOnly bool
	// WithContact keeps the contact fields of accounts (Email,
	// EmailVerified, Mobile), which needs ScopeUsersContact. Without it they
	// are removed before an account reaches the Store.
	WithContact bool
	// Logger receives one line per round that changed something or failed.
	// Optional.
	Logger *slog.Logger
	// OnSynced is called after every round that succeeded, for example to
	// drop caches derived from the mirror. Optional.
	OnSynced func(ctx context.Context, result SyncResult)
}

// SyncResult describes one round.
type SyncResult struct {
	// Full says whether the round was a full reconciliation.
	Full bool
	// Skipped says that the round did nothing because another replica holds
	// the lock of the Store (see Locker).
	Skipped bool
	// Tenants, Departments and Users count the rows written.
	Tenants     int
	Departments int
	Users       int
	// DeletedTenants, DeletedDepartments and DeletedUsers count the rows
	// marked as deleted.
	DeletedTenants     int
	DeletedDepartments int
	DeletedUsers       int
	// ContactMissing says that WithContact is set but IAM sent accounts
	// without contact fields: the grant lacks ScopeUsersContact.
	ContactMissing bool
	// StartedAt and FinishedAt frame the round.
	StartedAt  time.Time
	FinishedAt time.Time
}

// Syncer keeps a Store in step with the directory of IAM. It is safe for
// concurrent use; the Store must be as well, because EnsureUser writes while
// a round is running.
type Syncer struct {
	client *Client
	store  Store
	opts   SyncOptions
	log    *slog.Logger

	mu sync.Mutex // one round at a time
	// retryFullAt holds back the next full reconciliation after one failed.
	retryFullAt time.Time
	// applied remembers, per row, the updated_at that the mirror already
	// has, for the rows inside the overlap that every incremental round
	// reads again: they are not written a second time.
	applied applied

	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

const (
	minInterval      = time.Minute
	maxInterval      = 5 * time.Minute
	maxFullEvery     = 24 * time.Hour
	fullRetryBackoff = 15 * time.Minute
	// watermarkOverlap is how far an incremental pull reaches back behind
	// the watermark, for changes that IAM committed a moment late.
	watermarkOverlap = 5 * time.Second
	// chunk is the largest number of rows or IDs handed to a Store method.
	chunk = 500
	// confirmLimit is the largest number of accounts missing from a full
	// listing that are looked up one by one before they are deleted.
	confirmLimit = 200
)

// NewSyncer returns a Syncer that mirrors the directory behind c into s.
func NewSyncer(c *Client, s Store, o SyncOptions) *Syncer {
	switch {
	case o.Interval <= 0, o.Interval < minInterval:
		o.Interval = minInterval
	case o.Interval > maxInterval:
		o.Interval = maxInterval
	}
	if o.FullEvery <= 0 || o.FullEvery > maxFullEvery {
		o.FullEvery = maxFullEvery
	}
	if o.FullEvery < o.Interval {
		o.FullEvery = o.Interval
	}
	log := o.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	syncer := &Syncer{client: c, store: s, opts: o, log: log, now: time.Now, sleep: sleepContext}
	syncer.applied.reset()
	return syncer
}

// Interval returns the time between rounds after NewSyncer moved it into
// the allowed range.
func (s *Syncer) Interval() time.Duration { return s.opts.Interval }

// Run synchronises at once and then every Interval until ctx ends, and
// returns nil then. A full reconciliation runs first when the mirror never
// had one, and again every FullEvery. A round that fails is logged and
// tried again at the next Interval; the mirror keeps what it had. Run only
// returns an error when the Syncer has no Client or no Store.
func (s *Syncer) Run(ctx context.Context) error {
	if s.client == nil || s.store == nil {
		return errors.New("iamdir: a Syncer needs a Client and a Store")
	}
	for {
		s.scheduled(ctx)
		if err := s.sleep(ctx, s.opts.Interval); err != nil {
			return nil
		}
	}
}

// scheduled is one round of Run.
func (s *Syncer) scheduled(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	now := s.now()
	st, err := s.store.LoadState(ctx)
	if err != nil {
		s.log.Warn("directory sync: reading the state of the mirror failed", "error", err)
		return
	}
	full := st.LastFullAt.IsZero() || now.Sub(st.LastFullAt) >= s.opts.FullEvery
	s.mu.Lock()
	if full && now.Before(s.retryFullAt) {
		full = false
	}
	s.mu.Unlock()
	if !full && !st.LastSuccessAt.IsZero() && now.Sub(st.LastSuccessAt) >= 0 && now.Sub(st.LastSuccessAt) < s.opts.Interval/2 {
		return // another replica has just synchronised
	}
	_, err = s.sync(ctx, full, false)
	if err != nil && full && ctx.Err() == nil {
		// The reconciliation can wait; the changes of the last minutes
		// should not.
		s.mu.Lock()
		s.retryFullAt = now.Add(min(fullRetryBackoff, s.opts.FullEvery))
		s.mu.Unlock()
		_, _ = s.sync(ctx, false, false)
	}
}

// SyncOnce runs one round now. An incremental round (full false) reads what
// changed since the last round, including tombstones. A full round reads
// the whole directory, writes it, and then marks as deleted what the mirror
// has and the directory no longer does. Nothing is marked as deleted unless
// the whole directory was read successfully; a round that fails or is
// abandoned (ErrUnsafeSync) leaves the watermarks where they were, so the
// next round repeats it.
func (s *Syncer) SyncOnce(ctx context.Context, full bool) (SyncResult, error) {
	return s.sync(ctx, full, false)
}

// ForceFull runs a full reconciliation without the checks behind
// ErrUnsafeSync: for an operator who has confirmed that the directory
// really shrank that much.
func (s *Syncer) ForceFull(ctx context.Context) (SyncResult, error) {
	return s.sync(ctx, true, true)
}

func (s *Syncer) sync(ctx context.Context, full, force bool) (SyncResult, error) {
	res := SyncResult{Full: full}
	if s.client == nil || s.store == nil {
		return res, errors.New("iamdir: a Syncer needs a Client and a Store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res.StartedAt = s.now()
	if locker, ok := s.store.(Locker); ok {
		unlock, got, err := locker.TryLock(ctx)
		if err != nil {
			return res, fmt.Errorf("iamdir: locking the mirror: %w", err)
		}
		if !got {
			res.Skipped, res.FinishedAt = true, s.now()
			return res, nil
		}
		defer unlock()
	}
	err := s.round(ctx, &res, force)
	res.FinishedAt = s.now()
	if err != nil {
		s.log.Warn("directory sync failed", "full", full, "error", err)
		return res, err
	}
	level := slog.LevelDebug
	if full || res.Tenants+res.Departments+res.Users+res.DeletedTenants+res.DeletedDepartments+res.DeletedUsers > 0 {
		level = slog.LevelInfo
	}
	s.log.Log(ctx, level, "directory sync done", "full", full,
		"tenants", res.Tenants, "departments", res.Departments, "users", res.Users,
		"deleted_tenants", res.DeletedTenants, "deleted_departments", res.DeletedDepartments, "deleted_users", res.DeletedUsers,
		"duration", res.FinishedAt.Sub(res.StartedAt).String())
	if res.ContactMissing {
		s.log.Warn("directory sync: accounts came without contact fields; the grant on the directory lacks " + ScopeUsersContact)
	}
	if s.opts.OnSynced != nil {
		s.opts.OnSynced(ctx, res)
	}
	return res, nil
}

// round reads, checks and writes; the state is saved last, so a round that
// fails anywhere is repeated from the same watermarks.
func (s *Syncer) round(ctx context.Context, res *SyncResult, force bool) error {
	st, err := s.store.LoadState(ctx)
	if err != nil {
		return fmt.Errorf("iamdir: reading the state of the mirror: %w", err)
	}
	switch {
	case s.opts.AdminsOnly:
		err = s.syncAdmins(ctx, &st, res, force)
	case res.Full:
		err = s.syncFull(ctx, &st, res, force)
	default:
		err = s.syncChanges(ctx, &st, res)
	}
	if err != nil {
		return err
	}
	st.LastSuccessAt = s.now()
	if res.Full {
		st.LastFullAt = st.LastSuccessAt
	}
	if err := s.store.SaveState(ctx, st); err != nil {
		return fmt.Errorf("iamdir: saving the state of the mirror: %w", err)
	}
	return nil
}

// syncChanges is an incremental round: everything changed since the
// watermarks, tombstones included.
func (s *Syncer) syncChanges(ctx context.Context, st *State, res *SyncResult) error {
	if err := s.pullTenants(ctx, st, res, false, false); err != nil {
		return err
	}

	depts, err := s.client.Departments(ctx, DepartmentQuery{UpdatedSince: since(st.DepartmentsSince), IncludeDeleted: true})
	if err != nil {
		return fmt.Errorf("iamdir: listing departments: %w", err)
	}
	live, gone, mark, err := splitDepartments(depts)
	if err != nil {
		return err
	}
	have := func(d Department) bool { return known(s.applied.depts, d.ID, d.UpdatedAt) }
	live, gone = slices.DeleteFunc(live, have), slices.DeleteFunc(gone, have)
	if err := s.saveDepartments(ctx, live, res); err != nil {
		return err
	}
	if err := s.deleteDepartments(ctx, departmentIDs(gone), res); err != nil {
		return err
	}
	for _, d := range append(live, gone...) {
		s.applied.depts[d.ID] = d.UpdatedAt
	}

	userMark := st.UsersSince
	err = s.client.Users(ctx, UserQuery{UpdatedSince: since(st.UsersSince), IncludeDeleted: true}, func(page []User) error {
		var live, gone []User
		for i := range page {
			u := page[i]
			if u.ID == "" {
				return errors.New("iamdir: the directory returned an account without ID")
			}
			userMark = later(userMark, u.UpdatedAt)
			if u.Deleted() {
				if !known(s.applied.users, u.ID, u.UpdatedAt) {
					gone = append(gone, u)
				}
				continue
			}
			if err := checkUser(&u); err != nil {
				return err
			}
			if !known(s.applied.users, u.ID, u.UpdatedAt) {
				live = append(live, u)
			}
		}
		if err := s.saveUsers(ctx, live, res); err != nil {
			return err
		}
		for i := range live {
			s.applied.users[live[i].ID] = live[i].UpdatedAt
		}
		ids := make([]string, 0, len(gone))
		for i := range gone {
			ids = append(ids, gone[i].ID)
		}
		if err := s.deleteUsers(ctx, ids, res); err != nil {
			return err
		}
		for i := range gone {
			s.applied.users[gone[i].ID] = gone[i].UpdatedAt
		}
		return nil
	})
	if err != nil {
		return wrapListing("accounts", err)
	}
	st.DepartmentsSince = later(st.DepartmentsSince, mark)
	st.UsersSince = userMark
	s.applied.prune(st)
	return nil
}

// syncFull is a full reconciliation of tenants, departments and accounts.
func (s *Syncer) syncFull(ctx context.Context, st *State, res *SyncResult, force bool) error {
	// A reconciliation may delete; what was applied before counts no more.
	s.applied.reset()
	// What the mirror has now. Rows that appear later (EnsureUser during
	// the round) are not in these lists and so are never deleted by it.
	haveDepts, err := s.store.DepartmentIDs(ctx)
	if err != nil {
		return fmt.Errorf("iamdir: reading the departments of the mirror: %w", err)
	}
	haveUsers, err := s.store.UserIDs(ctx)
	if err != nil {
		return fmt.Errorf("iamdir: reading the accounts of the mirror: %w", err)
	}
	haveEffective, err := s.store.CountEffectiveUsers(ctx)
	if err != nil {
		return fmt.Errorf("iamdir: counting the accounts of the mirror: %w", err)
	}

	// Read everything before anything is written.
	tenants, haveTenants, err := s.readTenants(ctx, force)
	if err != nil {
		return err
	}
	depts, err := s.client.Departments(ctx, DepartmentQuery{})
	if err != nil {
		return fmt.Errorf("iamdir: listing departments: %w", err)
	}
	liveDepts, _, deptMark, err := splitDepartments(depts)
	if err != nil {
		return err
	}
	users, userMark, err := s.readUsers(ctx, UserQuery{})
	if err != nil {
		return err
	}
	effective := 0
	for i := range users {
		if users[i].Effective() {
			effective++
		}
	}
	if !force {
		switch {
		case len(haveDepts) > 5 && len(liveDepts) == 0:
			return fmt.Errorf("%w: the mirror has %d departments and the directory returned none", ErrUnsafeSync, len(haveDepts))
		case len(haveUsers) > 5 && len(users) == 0:
			return fmt.Errorf("%w: the mirror has %d accounts and the directory returned none", ErrUnsafeSync, len(haveUsers))
		case haveEffective > 20 && effective*2 < haveEffective:
			return fmt.Errorf("%w: the mirror has %d effective accounts and the directory returned %d", ErrUnsafeSync, haveEffective, effective)
		}
	}

	// Write what exists.
	if err := s.saveTenants(ctx, tenants, res); err != nil {
		return err
	}
	if err := s.saveDepartments(ctx, liveDepts, res); err != nil {
		return err
	}
	if err := s.saveUsers(ctx, users, res); err != nil {
		return err
	}

	// Only now, with the whole directory read and written: what the mirror
	// had and the directory no longer has is gone.
	seenUsers := make(map[string]bool, len(users))
	for i := range users {
		seenUsers[users[i].ID] = true
	}
	missing, err := s.confirmMissing(ctx, missingStrings(haveUsers, seenUsers), res)
	if err != nil {
		return err
	}
	if err := s.deleteUsers(ctx, missing, res); err != nil {
		return err
	}
	seenDepts := make(map[int64]bool, len(liveDepts))
	for i := range liveDepts {
		seenDepts[liveDepts[i].ID] = true
	}
	if err := s.deleteDepartments(ctx, missingInts(haveDepts, seenDepts), res); err != nil {
		return err
	}
	if err := s.deleteMissingTenants(ctx, haveTenants, tenants, res); err != nil {
		return err
	}
	for i := range tenants {
		st.TenantsSince = later(st.TenantsSince, tenants[i].UpdatedAt)
	}
	st.DepartmentsSince = later(st.DepartmentsSince, deptMark)
	st.UsersSince = later(st.UsersSince, userMark)
	// The next incremental round reads the overlap again; the mirror has
	// these rows already.
	for i := range tenants {
		s.applied.tenants[tenants[i].ID] = tenants[i].UpdatedAt
	}
	for i := range liveDepts {
		s.applied.depts[liveDepts[i].ID] = liveDepts[i].UpdatedAt
	}
	for i := range users {
		s.applied.users[users[i].ID] = users[i].UpdatedAt
	}
	s.applied.prune(st)
	return nil
}

// syncAdmins is a round of the AdminsOnly mode: the tenants, and the
// complete list of tenant administrators, reconciled every time.
func (s *Syncer) syncAdmins(ctx context.Context, st *State, res *SyncResult, force bool) error {
	have, err := s.store.UserIDs(ctx)
	if err != nil {
		return fmt.Errorf("iamdir: reading the accounts of the mirror: %w", err)
	}
	haveEffective, err := s.store.CountEffectiveUsers(ctx)
	if err != nil {
		return fmt.Errorf("iamdir: counting the accounts of the mirror: %w", err)
	}
	listed, mark, err := s.readUsers(ctx, UserQuery{AdminsOnly: true})
	if err != nil {
		return err
	}
	admins := listed[:0]
	effective := 0
	for i := range listed {
		if !listed[i].IsTenantAdmin {
			continue // not what was asked for; never store it as an administrator
		}
		admins = append(admins, listed[i])
		if listed[i].Effective() {
			effective++
		}
	}
	if !force {
		switch {
		case len(have) > 0 && len(admins) == 0:
			return fmt.Errorf("%w: the mirror has %d administrators and the directory returned none", ErrUnsafeSync, len(have))
		case haveEffective > 20 && effective*2 < haveEffective:
			return fmt.Errorf("%w: the mirror has %d effective administrators and the directory returned %d", ErrUnsafeSync, haveEffective, effective)
		}
	}
	if err := s.pullTenants(ctx, st, res, res.Full, force); err != nil {
		return err
	}
	if err := s.saveUsers(ctx, admins, res); err != nil {
		return err
	}
	seen := make(map[string]bool, len(admins))
	for i := range admins {
		seen[admins[i].ID] = true
	}
	missing, err := s.confirmMissing(ctx, missingStrings(have, seen), res)
	if err != nil {
		return err
	}
	if err := s.deleteUsers(ctx, missing, res); err != nil {
		return err
	}
	st.UsersSince = later(st.UsersSince, mark)
	return nil
}

// pullTenants reads and writes tenants: those changed since the watermark,
// or all of them with reconciliation.
func (s *Syncer) pullTenants(ctx context.Context, st *State, res *SyncResult, full, force bool) error {
	if full {
		s.applied.reset()
		tenants, have, err := s.readTenants(ctx, force)
		if err != nil {
			return err
		}
		if err := s.saveTenants(ctx, tenants, res); err != nil {
			return err
		}
		if err := s.deleteMissingTenants(ctx, have, tenants, res); err != nil {
			return err
		}
		for i := range tenants {
			st.TenantsSince = later(st.TenantsSince, tenants[i].UpdatedAt)
			s.applied.tenants[tenants[i].ID] = tenants[i].UpdatedAt
		}
		s.applied.prune(st)
		return nil
	}
	tenants, err := s.client.Tenants(ctx, since(st.TenantsSince))
	if err != nil {
		return fmt.Errorf("iamdir: listing tenants: %w", err)
	}
	if tenants, err = checkTenants(tenants); err != nil {
		return err
	}
	mark := st.TenantsSince
	for i := range tenants {
		mark = later(mark, tenants[i].UpdatedAt)
	}
	tenants = slices.DeleteFunc(tenants, func(t Tenant) bool { return known(s.applied.tenants, t.ID, t.UpdatedAt) })
	if err := s.saveTenants(ctx, tenants, res); err != nil {
		return err
	}
	for i := range tenants {
		s.applied.tenants[tenants[i].ID] = tenants[i].UpdatedAt
	}
	st.TenantsSince = mark
	s.applied.prune(st)
	return nil
}

// readTenants reads all tenants and the tenant IDs of the mirror, and
// refuses an empty list where there were tenants.
func (s *Syncer) readTenants(ctx context.Context, force bool) (tenants []Tenant, have []int64, err error) {
	if have, err = s.store.TenantIDs(ctx); err != nil {
		return nil, nil, fmt.Errorf("iamdir: reading the tenants of the mirror: %w", err)
	}
	if tenants, err = s.client.Tenants(ctx, time.Time{}); err != nil {
		return nil, nil, fmt.Errorf("iamdir: listing tenants: %w", err)
	}
	if tenants, err = checkTenants(tenants); err != nil {
		return nil, nil, err
	}
	if !force && len(have) > 0 && len(tenants) == 0 {
		return nil, nil, fmt.Errorf("%w: the mirror has %d tenants and the directory returned none", ErrUnsafeSync, len(have))
	}
	return tenants, have, nil
}

// readUsers collects a complete listing of live accounts, one entry per
// account.
func (s *Syncer) readUsers(ctx context.Context, q UserQuery) (users []User, mark time.Time, err error) {
	index := map[string]int{}
	err = s.client.Users(ctx, q, func(page []User) error {
		for i := range page {
			u := page[i]
			if u.ID == "" {
				return errors.New("iamdir: the directory returned an account without ID")
			}
			if u.Deleted() {
				continue
			}
			if err := checkUser(&u); err != nil {
				return err
			}
			mark = later(mark, u.UpdatedAt)
			// An account that changes while the listing runs can appear
			// on two pages; the later one is the newer.
			if at, dup := index[u.ID]; dup {
				users[at] = u
				continue
			}
			index[u.ID] = len(users)
			users = append(users, u)
		}
		return nil
	})
	if err != nil {
		return nil, time.Time{}, wrapListing("accounts", err)
	}
	return users, mark, nil
}

// confirmMissing looks at the accounts that a complete listing did not
// contain before they are deleted: an account that changed while the
// listing ran can be missed by it. Those that still belong in the mirror
// are saved instead. Beyond confirmLimit the listing is taken at its word.
func (s *Syncer) confirmMissing(ctx context.Context, missing []string, res *SyncResult) ([]string, error) {
	if len(missing) == 0 || len(missing) > confirmLimit {
		return missing, nil
	}
	var gone []string
	var back []User
	for _, id := range missing {
		u, err := s.client.User(ctx, id)
		switch {
		case errors.Is(err, ErrNotFound):
			gone = append(gone, id)
		case err != nil:
			return nil, fmt.Errorf("iamdir: looking up an account that the listing did not contain: %w", err)
		case u.Deleted(), s.opts.AdminsOnly && !u.IsTenantAdmin, checkUser(u) != nil:
			gone = append(gone, id)
		default:
			back = append(back, *u)
		}
	}
	return gone, s.saveUsers(ctx, back, res)
}

// EnsureUser looks one account up in IAM and brings the mirror up to date
// with the answer, for the moment an account signs in, or is acted for, and
// the mirror does not have it yet (or the caller wants to be sure it is
// current). It returns the account as IAM has it now; the caller still
// checks Effective and, for administration, IsTenantAdmin.
//
// An account that does not exist, a deleted one and a platform account are
// ErrNotFound; a deleted one is marked as deleted in the mirror as well.
// The tenant of the account is added to the mirror when it is missing. With
// AdminsOnly an account that is no administrator is returned but not
// stored, and removed from the mirror if it was there.
func (s *Syncer) EnsureUser(ctx context.Context, sub string) (*User, error) {
	if s.client == nil || s.store == nil {
		return nil, errors.New("iamdir: a Syncer needs a Client and a Store")
	}
	u, err := s.client.User(ctx, sub)
	if err != nil {
		return nil, err
	}
	if u.Deleted() {
		if err := s.store.DeleteUsers(ctx, []string{u.ID}); err != nil {
			return nil, fmt.Errorf("iamdir: marking the account as deleted: %w", err)
		}
		return nil, ErrNotFound
	}
	if err := checkUser(u); err != nil {
		return nil, err
	}
	if !s.opts.WithContact {
		stripContact(u)
	}
	if s.opts.AdminsOnly && !u.IsTenantAdmin {
		if err := s.store.DeleteUsers(ctx, []string{u.ID}); err != nil {
			return nil, fmt.Errorf("iamdir: removing the account from the mirror: %w", err)
		}
		return u, nil
	}
	have, err := s.store.TenantIDs(ctx)
	if err != nil {
		return nil, fmt.Errorf("iamdir: reading the tenants of the mirror: %w", err)
	}
	if !slices.Contains(have, u.TenantID) {
		tenants, err := s.client.Tenants(ctx, time.Time{})
		if err != nil {
			return nil, fmt.Errorf("iamdir: listing tenants: %w", err)
		}
		at := slices.IndexFunc(tenants, func(t Tenant) bool { return t.ID == u.TenantID })
		if at < 0 {
			return nil, fmt.Errorf("iamdir: the directory has the account but not its tenant %d", u.TenantID)
		}
		if err := s.store.SaveTenants(ctx, tenants[at:at+1]); err != nil {
			return nil, fmt.Errorf("iamdir: saving the tenant: %w", err)
		}
	}
	if err := s.store.SaveUsers(ctx, []User{*u}); err != nil {
		return nil, fmt.Errorf("iamdir: saving the account: %w", err)
	}
	return u, nil
}

func (s *Syncer) saveTenants(ctx context.Context, tenants []Tenant, res *SyncResult) error {
	for part := range slices.Chunk(tenants, chunk) {
		if err := s.store.SaveTenants(ctx, part); err != nil {
			return fmt.Errorf("iamdir: saving tenants: %w", err)
		}
		res.Tenants += len(part)
	}
	return nil
}

func (s *Syncer) saveDepartments(ctx context.Context, depts []Department, res *SyncResult) error {
	for part := range slices.Chunk(depts, chunk) {
		if err := s.store.SaveDepartments(ctx, part); err != nil {
			return fmt.Errorf("iamdir: saving departments: %w", err)
		}
		res.Departments += len(part)
	}
	return nil
}

func (s *Syncer) saveUsers(ctx context.Context, users []User, res *SyncResult) error {
	for i := range users {
		if !s.opts.WithContact {
			stripContact(&users[i])
		} else if !users[i].HasContact {
			res.ContactMissing = true
		}
	}
	for part := range slices.Chunk(users, chunk) {
		if err := s.store.SaveUsers(ctx, part); err != nil {
			return fmt.Errorf("iamdir: saving accounts: %w", err)
		}
		res.Users += len(part)
	}
	return nil
}

func (s *Syncer) deleteUsers(ctx context.Context, ids []string, res *SyncResult) error {
	for part := range slices.Chunk(ids, chunk) {
		if err := s.store.DeleteUsers(ctx, part); err != nil {
			return fmt.Errorf("iamdir: marking accounts as deleted: %w", err)
		}
		res.DeletedUsers += len(part)
	}
	return nil
}

func (s *Syncer) deleteDepartments(ctx context.Context, ids []int64, res *SyncResult) error {
	for part := range slices.Chunk(ids, chunk) {
		if err := s.store.DeleteDepartments(ctx, part); err != nil {
			return fmt.Errorf("iamdir: marking departments as deleted: %w", err)
		}
		res.DeletedDepartments += len(part)
	}
	return nil
}

func (s *Syncer) deleteMissingTenants(ctx context.Context, have []int64, tenants []Tenant, res *SyncResult) error {
	seen := make(map[int64]bool, len(tenants))
	for i := range tenants {
		seen[tenants[i].ID] = true
	}
	for part := range slices.Chunk(missingInts(have, seen), chunk) {
		if err := s.store.DeleteTenants(ctx, part); err != nil {
			return fmt.Errorf("iamdir: marking tenants as deleted: %w", err)
		}
		res.DeletedTenants += len(part)
	}
	return nil
}

// checkTenants refuses tenants that IAM cannot have issued and keeps one
// entry per tenant.
func checkTenants(tenants []Tenant) ([]Tenant, error) {
	index := map[int64]int{}
	out := tenants[:0]
	for _, t := range tenants {
		if t.ID <= 1 {
			return nil, fmt.Errorf("iamdir: the directory returned a tenant with the ID %d; tenant IDs are greater than 1", t.ID)
		}
		if at, dup := index[t.ID]; dup {
			out[at] = t
			continue
		}
		index[t.ID] = len(out)
		out = append(out, t)
	}
	return out, nil
}

// splitDepartments separates tombstones from departments, checks the
// departments and orders them so that parents come before their children.
// mark is the latest change among all of them.
func splitDepartments(depts []Department) (live, gone []Department, mark time.Time, err error) {
	index := map[int64]int{}
	for _, d := range depts {
		if d.ID <= 0 {
			return nil, nil, mark, errors.New("iamdir: the directory returned a department without ID")
		}
		mark = later(mark, d.UpdatedAt)
		if d.Deleted() {
			gone = append(gone, d)
			continue
		}
		if err := checkDepartment(&d); err != nil {
			return nil, nil, mark, err
		}
		if at, dup := index[d.ID]; dup {
			live[at] = d
			continue
		}
		index[d.ID] = len(live)
		live = append(live, d)
	}
	// A department listed live and as a tombstone was deleted in between;
	// the order of the listing (oldest change first) says which is newer,
	// and only the last word counts.
	if len(gone) > 0 && len(live) > 0 {
		last := map[int64]bool{}
		for _, d := range depts {
			last[d.ID] = d.Deleted()
		}
		live = slices.DeleteFunc(live, func(d Department) bool { return last[d.ID] })
		gone = slices.DeleteFunc(gone, func(d Department) bool { return !last[d.ID] })
	}
	slices.SortStableFunc(live, func(a, b Department) int { return len(PathIDs(a.Path)) - len(PathIDs(b.Path)) })
	return live, gone, mark, nil
}

// checkDepartment refuses a department whose path does not say what its ID
// and its parent say: decisions about "this department and below" rest on
// the path.
func checkDepartment(d *Department) error {
	ids := PathIDs(d.Path)
	switch {
	case d.TenantID <= 1:
		return fmt.Errorf("iamdir: the directory returned department %d without a tenant", d.ID)
	case ids == nil || ids[len(ids)-1] != d.ID:
		return fmt.Errorf("iamdir: the directory returned department %d with a path that does not end in it", d.ID)
	case d.ParentID == 0 && len(ids) != 1, d.ParentID != 0 && (len(ids) < 2 || ids[len(ids)-2] != d.ParentID):
		return fmt.Errorf("iamdir: the directory returned department %d with a path that does not match its parent", d.ID)
	}
	return nil
}

// checkUser refuses an account that IAM cannot have issued.
func checkUser(u *User) error {
	if u.ID == "" {
		return errors.New("iamdir: the directory returned an account without ID")
	}
	if u.TenantID <= 1 {
		return errors.New("iamdir: the directory returned an account without a tenant")
	}
	return nil
}

func stripContact(u *User) {
	u.Email, u.EmailVerified, u.Mobile, u.HasContact = "", false, "", false
}

func departmentIDs(depts []Department) []int64 {
	ids := make([]int64, 0, len(depts))
	for i := range depts {
		ids = append(ids, depts[i].ID)
	}
	return ids
}

// applied is the memory of what the mirror already has: per row the
// updated_at that was written last. It only ever holds the rows inside the
// overlap behind the watermarks, and it is forgotten when the process ends,
// which costs one repeated write of those rows.
type applied struct {
	tenants map[int64]time.Time
	depts   map[int64]time.Time
	users   map[string]time.Time
}

func (a *applied) reset() {
	a.tenants, a.depts, a.users = map[int64]time.Time{}, map[int64]time.Time{}, map[string]time.Time{}
}

// known reports whether the row with this ID was applied in exactly this
// state.
func known[K comparable](m map[K]time.Time, id K, at time.Time) bool {
	old, ok := m[id]
	return ok && !at.IsZero() && old.Equal(at)
}

// prune forgets the rows that no incremental round will read again.
func (a *applied) prune(st *State) {
	for id, at := range a.tenants {
		if at.Before(since(st.TenantsSince)) {
			delete(a.tenants, id)
		}
	}
	for id, at := range a.depts {
		if at.Before(since(st.DepartmentsSince)) {
			delete(a.depts, id)
		}
	}
	for id, at := range a.users {
		if at.Before(since(st.UsersSince)) {
			delete(a.users, id)
		}
	}
}

// since is the lower bound of an incremental pull for a watermark.
func since(mark time.Time) time.Time {
	if mark.IsZero() {
		return mark
	}
	return mark.Add(-watermarkOverlap)
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func missingStrings(have []string, seen map[string]bool) []string {
	var out []string
	for _, id := range have {
		if !seen[id] {
			out = append(out, id)
		}
	}
	return out
}

func missingInts(have []int64, seen map[int64]bool) []int64 {
	var out []int64
	for _, id := range have {
		if !seen[id] {
			out = append(out, id)
		}
	}
	return out
}

// wrapListing adds what was being listed to an error of the client; an
// error of the Store or of the checks already says what it is.
func wrapListing(what string, err error) error {
	var api *APIError
	if errors.As(err, &api) || errors.Is(err, ErrNotFound) {
		return fmt.Errorf("iamdir: listing %s: %w", what, err)
	}
	return err
}
