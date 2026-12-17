package iamdir_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	iam "github.com/nixuw/iam-go-sdk"
	"github.com/nixuw/iam-go-sdk/iamdir"
	"github.com/nixuw/iam-go-sdk/iamtest"
)

var ctx = context.Background()

const mirrorID = "svc_mirror"

// clock is a settable clock shared by the fake issuer and the Syncer.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *clock { return &clock{now: time.Now().UTC().Truncate(time.Second)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// tamper lets a test look at, change or fail the directory requests of one
// client.
type tamper struct {
	base http.RoundTripper
	mu   sync.Mutex
	// fail returns an error for a request that must not reach the directory.
	fail func(*http.Request) error
	// rewrite changes the body of a successful response.
	rewrite func(*http.Request, []byte) []byte
}

func (t *tamper) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	fail, rewrite := t.fail, t.rewrite
	t.mu.Unlock()
	if fail != nil && strings.HasPrefix(req.URL.Path, iamtest.PathDirectory) {
		if err := fail(req); err != nil {
			return nil, err
		}
	}
	res, err := t.base.RoundTrip(req)
	if err != nil || rewrite == nil || res.StatusCode != http.StatusOK || !strings.HasPrefix(req.URL.Path, iamtest.PathDirectory) {
		return res, err
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		return nil, err
	}
	body = rewrite(req, body)
	res.Body = io.NopCloser(bytes.NewReader(body))
	res.ContentLength = int64(len(body))
	res.Header.Del("Content-Length")
	return res, nil
}

func (t *tamper) set(fail func(*http.Request) error, rewrite func(*http.Request, []byte) []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fail, t.rewrite = fail, rewrite
}

// env is a fake IAM with a directory, and a client of it.
type env struct {
	iss    *iamtest.Issuer
	dir    *iamtest.Directory
	clock  *clock
	client *iamdir.Client
	net    *tamper
	waits  *[]time.Duration
}

// newEnv starts a fake IAM whose directory the service credential may read
// with the given permission codes (none: tenants, departments, accounts).
func newEnv(t *testing.T, scopes ...string) *env {
	t.Helper()
	iss := iamtest.NewIssuer(t)
	c := newClock()
	iss.SetClock(c.Now)
	iss.AddServiceClient(iamtest.ServiceClient{ID: mirrorID, Secrets: []string{"mirror-secret-for-tests"}})
	iss.Directory().Grant(mirrorID, scopes...)
	caller, err := iam.NewCaller(ctx, iam.CallerConfig{
		Issuer: iss.URL(), ClientID: mirrorID, Credential: iam.ClientSecret("mirror-secret-for-tests"), HTTPClient: iss.HTTPClient(),
	})
	if err != nil {
		t.Fatalf("NewCaller: %v", err)
	}
	net := &tamper{base: iss.HTTPClient().Transport}
	client, err := iamdir.NewClient(iamdir.ClientConfig{
		Caller: caller, BaseURL: iss.URL(), Resource: iamtest.DirectoryResource, HTTPClient: &http.Client{Transport: net},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	waits := &[]time.Duration{}
	client.SetSleep(func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)
		return nil
	})
	return &env{iss: iss, dir: iss.Directory(), clock: c, client: client, net: net, waits: waits}
}

// syncer returns a Syncer on the clock of the environment.
func (e *env) syncer(store iamdir.Store, o iamdir.SyncOptions) *iamdir.Syncer {
	s := iamdir.NewSyncer(e.client, store, o)
	s.SetClock(e.clock.Now)
	return s
}

// The directory most tests start from: two tenants; in tenant 1001 a small
// tree (1 > 3 > 12, 1 > 5) with an administrator and three employees, in
// tenant 1002 one department and its administrator.
const (
	adminA = "a0000000-0000-4000-8000-000000000001"
	wangID = "a0000000-0000-4000-8000-000000000002"
	liID   = "a0000000-0000-4000-8000-000000000003"
	zhaoID = "a0000000-0000-4000-8000-000000000004"
	adminB = "b0000000-0000-4000-8000-000000000001"
)

func (e *env) seed() {
	e.dir.PutTenant(iamdir.Tenant{ID: 1001, Name: "Example One", LoginDomain: "one.example.test"})
	e.dir.PutTenant(iamdir.Tenant{ID: 1002, Name: "Example Two", LoginDomain: "two.example.test"})
	e.dir.PutDepartment(iamdir.Department{ID: 1, TenantID: 1001, Name: "Head Office", ManagerUserIDs: []string{adminA}})
	e.dir.PutDepartment(iamdir.Department{ID: 3, TenantID: 1001, Name: "Operations", ParentID: 1})
	e.dir.PutDepartment(iamdir.Department{ID: 12, TenantID: 1001, Name: "Legal", ParentID: 3, ManagerUserIDs: []string{wangID, liID}})
	e.dir.PutDepartment(iamdir.Department{ID: 5, TenantID: 1001, Name: "Sales", ParentID: 1})
	e.dir.PutDepartment(iamdir.Department{ID: 20, TenantID: 1002, Name: "Everyone"})
	admin := iamtest.DirectoryUser(adminA, 1001, "admin", 1)
	admin.IsTenantAdmin = true
	e.dir.PutUser(admin)
	wang := iamtest.DirectoryUser(wangID, 1001, "wx", 12, 5)
	wang.DisplayName, wang.EmployeeNo, wang.Position, wang.HiredAt = "Wang Xin", "10023", "Counsel", "2026-01-02"
	wang.Email, wang.EmailVerified, wang.Mobile = "wx@one.example.test", true, "13800000000"
	e.dir.PutUser(wang)
	e.dir.PutUser(iamtest.DirectoryUser(liID, 1001, "li", 12))
	e.dir.PutUser(iamtest.DirectoryUser(zhaoID, 1001, "zhao", 5))
	other := iamtest.DirectoryUser(adminB, 1002, "admin", 20)
	other.IsTenantAdmin = true
	e.dir.PutUser(other)
}

func contextCancelled() (context.Context, context.CancelFunc) {
	c, cancel := context.WithCancel(ctx)
	cancel()
	return c, cancel
}
