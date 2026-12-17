package tenantmig_test

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/nixuw/iam-go-sdk/tenantmig"
)

var ctx = context.Background()

// recorder is a database/sql driver that records every connection and every
// statement and executes nothing: the tests here are about what must never
// reach a database.
type recorder struct {
	mu         sync.Mutex
	opened     int
	statements []string
}

func (r *recorder) Open(string) (driver.Conn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.opened++
	return &recorderConn{r}, nil
}

func (r *recorder) touched() (int, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.opened, append([]string(nil), r.statements...)
}

type recorderConn struct{ r *recorder }

func (c *recorderConn) Prepare(query string) (driver.Stmt, error) {
	c.r.mu.Lock()
	c.r.statements = append(c.r.statements, query)
	c.r.mu.Unlock()
	return nil, errors.New("the recorder executes nothing")
}
func (c *recorderConn) Close() error              { return nil }
func (c *recorderConn) Begin() (driver.Tx, error) { return nil, errors.New("no transactions") }

var register sync.Once

// newDB returns a database handle on a fresh recorder.
func newDB(t *testing.T) (*sql.DB, *recorder) {
	t.Helper()
	register.Do(func() { sql.Register("tenantmig-recorder", proxy{}) })
	r := &recorder{}
	current.Store(r)
	db, err := sql.Open("tenantmig-recorder", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, r
}

// proxy forwards to the recorder of the running test.
type proxy struct{}

var current syncValue

type syncValue struct {
	mu sync.Mutex
	r  *recorder
}

func (s *syncValue) Store(r *recorder) { s.mu.Lock(); s.r = r; s.mu.Unlock() }
func (s *syncValue) Load() *recorder   { s.mu.Lock(); defer s.mu.Unlock(); return s.r }

func (proxy) Open(name string) (driver.Conn, error) { return current.Load().Open(name) }

var columns = []tenantmig.Column{
	{Table: "orders", Old: "company_id", New: "tenant_id"},
	{Table: "sessions", Old: "tenant_id", New: "tenant_id", String: true},
	{Table: "devices", New: "tenant_id"},
}

type stepFunc func(context.Context, *sql.DB, []tenantmig.Column, tenantmig.Options) (tenantmig.Report, error)

var steps = map[string]stepFunc{"inventory": tenantmig.Inventory, "rewrite": tenantmig.Rewrite, "verify": tenantmig.Verify}

// Acceptance G01 and plan 7.4-2: without a tenant ID the migration fails at
// once. No connection is opened, no statement is sent, no record is written.
func TestNoTenantIDNothingHappens(t *testing.T) {
	for name, step := range steps {
		for _, id := range []int64{0, 1, -1001} {
			db, rec := newDB(t)
			dir := filepath.Join(t.TempDir(), "records")
			rep, err := step(ctx, db, columns, tenantmig.Options{TenantID: id, Map: map[string]int64{"1": 1001}, ReportDir: dir})
			if !errors.Is(err, tenantmig.ErrTenantIDRequired) {
				t.Errorf("%s with tenant ID %d: %v, want ErrTenantIDRequired", name, id, err)
			}
			if opened, statements := rec.touched(); opened != 0 || len(statements) != 0 {
				t.Errorf("%s with tenant ID %d: %d connections, statements %q", name, id, opened, statements)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s with tenant ID %d wrote records", name, id)
			}
			if len(rep.Tables) != 0 || rep.OK {
				t.Errorf("%s with tenant ID %d returned a report: %+v", name, id, rep)
			}
		}
	}
}

// Everything else that is wrong with the arguments is found before the
// database is touched as well.
func TestInvalidArgumentsNothingHappens(t *testing.T) {
	good := tenantmig.Options{TenantID: 1001, Map: map[string]int64{"1": 1001}, ReportDir: "records"}
	for name, tc := range map[string]struct {
		cols   []tenantmig.Column
		mutate func(*tenantmig.Options)
	}{
		"no report directory":            {columns, func(o *tenantmig.Options) { o.ReportDir = " " }},
		"no columns":                     {nil, func(*tenantmig.Options) {}},
		"table name with SQL":            {[]tenantmig.Column{{Table: "orders; DROP TABLE orders", New: "tenant_id"}}, func(*tenantmig.Options) {}},
		"table name with a backtick":     {[]tenantmig.Column{{Table: "orders`", New: "tenant_id"}}, func(*tenantmig.Options) {}},
		"table name with a schema":       {[]tenantmig.Column{{Table: "other.orders", New: "tenant_id"}}, func(*tenantmig.Options) {}},
		"column name with SQL":           {[]tenantmig.Column{{Table: "orders", New: "tenant_id = 1 --"}}, func(*tenantmig.Options) {}},
		"old column name with SQL":       {[]tenantmig.Column{{Table: "orders", Old: "a) OR (1=1", New: "tenant_id"}}, func(*tenantmig.Options) {}},
		"no tenant column":               {[]tenantmig.Column{{Table: "orders", Old: "company_id"}}, func(*tenantmig.Options) {}},
		"the same column twice":          {append(append([]tenantmig.Column{}, columns...), columns[0]), func(*tenantmig.Options) {}},
		"old value mapped to tenant 1":   {columns, func(o *tenantmig.Options) { o.Map = map[string]int64{"7": 1} }},
		"old value mapped to tenant 0":   {columns, func(o *tenantmig.Options) { o.Map = map[string]int64{"7": 0} }},
		"old value 0 mapped":             {columns, func(o *tenantmig.Options) { o.Map = map[string]int64{"0": 1001} }},
		"empty old value mapped":         {columns, func(o *tenantmig.Options) { o.Map = map[string]int64{"": 1001} }},
		"blank old value mapped":         {columns, func(o *tenantmig.Options) { o.Map = map[string]int64{"  ": 1001} }},
		"old value that is a new tenant": {columns, func(o *tenantmig.Options) { o.Map = map[string]int64{"1": 1001, "1001": 1002} }},
		"old value that is the tenant":   {columns, func(o *tenantmig.Options) { o.TenantID = 1005; o.Map = map[string]int64{"1005": 1001} }},
		"assignment for an unknown table": {columns, func(o *tenantmig.Options) {
			o.Assign = []tenantmig.RowAssignment{{Table: "users", Key: map[string]string{"id": "1"}, TenantID: 1001}}
		}},
		"assignment for an unknown column": {columns, func(o *tenantmig.Options) {
			o.Assign = []tenantmig.RowAssignment{{Table: "orders", Column: "owner_tenant_id", Key: map[string]string{"id": "1"}, TenantID: 1001}}
		}},
		"assignment without key": {columns, func(o *tenantmig.Options) {
			o.Assign = []tenantmig.RowAssignment{{Table: "orders", TenantID: 1001}}
		}},
		"assignment with SQL in the key": {columns, func(o *tenantmig.Options) {
			o.Assign = []tenantmig.RowAssignment{{Table: "orders", Key: map[string]string{"id = id OR id": "1"}, TenantID: 1001}}
		}},
		"assignment to tenant 1": {columns, func(o *tenantmig.Options) {
			o.Assign = []tenantmig.RowAssignment{{Table: "orders", Key: map[string]string{"id": "1"}, TenantID: 1}}
		}},
		"assignment to tenant 0": {columns, func(o *tenantmig.Options) {
			o.Assign = []tenantmig.RowAssignment{{Table: "orders", Key: map[string]string{"id": "1"}}}
		}},
		"assignment that does not say which tenant column": {
			append(append([]tenantmig.Column{}, columns...), tenantmig.Column{Table: "orders", New: "owner_tenant_id"}),
			func(o *tenantmig.Options) {
				o.Assign = []tenantmig.RowAssignment{{Table: "orders", Key: map[string]string{"id": "1"}, TenantID: 1001}}
			},
		},
	} {
		for stepName, step := range steps {
			db, rec := newDB(t)
			opt := good
			opt.ReportDir = filepath.Join(t.TempDir(), "records")
			tc.mutate(&opt)
			if _, err := step(ctx, db, tc.cols, opt); err == nil {
				t.Errorf("%s (%s): accepted", name, stepName)
			}
			if opened, statements := rec.touched(); opened != 0 || len(statements) != 0 {
				t.Errorf("%s (%s): %d connections, statements %q", name, stepName, opened, statements)
			}
		}
	}
	// An identity mapping on a column rewritten in place is no chain.
	db, rec := newDB(t)
	_, err := tenantmig.Inventory(ctx, db, columns, tenantmig.Options{TenantID: 1001, Map: map[string]int64{"1001": 1001}, ReportDir: t.TempDir()})
	if opened, _ := rec.touched(); err == nil || opened == 0 {
		t.Fatalf("a valid configuration must get as far as the database (which executes nothing here): %v", err)
	}
}

// Rewrite and Verify need the inventory of the report directory; without it
// they stop before the first statement.
func TestStepsNeedTheInventory(t *testing.T) {
	for _, name := range []string{"rewrite", "verify"} {
		db, rec := newDB(t)
		_, err := steps[name](ctx, db, columns, tenantmig.Options{TenantID: 1001, Map: map[string]int64{"1": 1001}, ReportDir: t.TempDir()})
		if err == nil || !strings.Contains(err.Error(), "inventory") {
			t.Errorf("%s without inventory: %v", name, err)
		}
		if opened, statements := rec.touched(); opened != 0 || len(statements) != 0 {
			t.Errorf("%s without inventory: %d connections, statements %q", name, opened, statements)
		}
	}
}

// The command checks its flags before it opens the database.
func TestCommandChecksBeforeOpening(t *testing.T) {
	assignments := filepath.Join(t.TempDir(), "rows.json")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(assignments, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`[{"table":"orders","key":{"id":"7"},"tenant_id":1001}]`)
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		args []string
		want error
	}{
		"no tenant ID":           {[]string{"-step", "rewrite", "-map", "1=1001", "-report-dir", dir}, tenantmig.ErrTenantIDRequired},
		"tenant ID 0":            {[]string{"-step", "rewrite", "-tenant-id", "0", "-report-dir", dir}, tenantmig.ErrTenantIDRequired},
		"tenant ID 1":            {[]string{"-step", "inventory", "-tenant-id", "1", "-report-dir", dir}, tenantmig.ErrTenantIDRequired},
		"no arguments at all":    {nil, tenantmig.ErrTenantIDRequired},
		"no step":                {[]string{"-tenant-id", "1001", "-report-dir", dir}, nil},
		"unknown step":           {[]string{"-step", "all", "-tenant-id", "1001", "-report-dir", dir}, nil},
		"no report directory":    {[]string{"-step", "inventory", "-tenant-id", "1001"}, nil},
		"tenant ID not a number": {[]string{"-step", "inventory", "-tenant-id", "ptidata", "-report-dir", dir}, nil},
		"map without tenant":     {[]string{"-step", "inventory", "-tenant-id", "1001", "-map", "1", "-report-dir", dir}, nil},
		"map to a name":          {[]string{"-step", "inventory", "-tenant-id", "1001", "-map", "1=acme", "-report-dir", dir}, nil},
		"map to tenant 1":        {[]string{"-step", "inventory", "-tenant-id", "1001", "-map", "7=1", "-report-dir", dir}, nil},
		"map of the value 0":     {[]string{"-step", "inventory", "-tenant-id", "1001", "-map", "0=1001", "-report-dir", dir}, nil},
		"the same value twice":   {[]string{"-step", "inventory", "-tenant-id", "1001", "-map", "1=1001", "-map", "1=1002", "-report-dir", dir}, nil},
		"stray argument":         {[]string{"-step", "inventory", "-tenant-id", "1001", "-report-dir", dir, "now"}, nil},
		"unknown flag":           {[]string{"-step", "inventory", "-tenant-id", "1001", "-report-dir", dir, "-force"}, nil},
		"missing assignments":    {[]string{"-step", "rewrite", "-tenant-id", "1001", "-assign", assignments + ".missing", "-report-dir", dir}, nil},
		"assignment for a table that is not migrated": {[]string{"-step", "rewrite", "-tenant-id", "1001", "-assign", assignments, "-report-dir", dir}, nil},
	} {
		opened := 0
		var out, errOut bytes.Buffer
		cmd := tenantmig.Command{
			Name:    "example-service tenant-migrate",
			Columns: []tenantmig.Column{{Table: "devices", New: "tenant_id"}},
			Open:    func(context.Context) (*sql.DB, error) { opened++; return nil, errors.New("must not be reached") },
			Stdout:  &out, Stderr: &errOut,
		}
		err := cmd.Run(ctx, tc.args)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s: %v", name, err)
		}
		if opened != 0 {
			t.Errorf("%s: the database was opened", name)
		}
		if out.Len() != 0 {
			t.Errorf("%s: output %q", name, out.String())
		}
	}

	// An assignments file with a typo in a field name is refused, not
	// half-read.
	write(`[{"table":"devices","key":{"id":"7"},"tenant":1001}]`)
	opened := 0
	cmd := tenantmig.Command{
		Columns: []tenantmig.Column{{Table: "devices", New: "tenant_id"}},
		Open:    func(context.Context) (*sql.DB, error) { opened++; return nil, errors.New("must not be reached") },
		Stdout:  io.Discard, Stderr: io.Discard,
	}
	if err := cmd.Run(ctx, []string{"-step", "rewrite", "-tenant-id", "1001", "-assign", assignments, "-report-dir", dir}); err == nil || opened != 0 {
		t.Fatalf("assignments with an unknown field: %v (opened %d)", err, opened)
	}
	// A command that was put together wrongly says so.
	for name, cmd := range map[string]tenantmig.Command{
		"no Open":       {Columns: columns},
		"no columns":    {Open: func(context.Context) (*sql.DB, error) { return nil, nil }},
		"columns twice": {Columns: columns, ColumnsFunc: func(context.Context, *sql.DB) ([]tenantmig.Column, error) { return nil, nil }, Open: func(context.Context) (*sql.DB, error) { return nil, nil }},
	} {
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
		if err := cmd.Run(ctx, []string{"-step", "inventory", "-tenant-id", "1001", "-report-dir", dir}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Valid flags reach Open, exactly once, and its error comes back.
	down := errors.New("database down")
	opened = 0
	cmd = tenantmig.Command{
		Columns: columns,
		Open:    func(context.Context) (*sql.DB, error) { opened++; return nil, down },
		Stdout:  io.Discard, Stderr: io.Discard,
	}
	err := cmd.Run(ctx, []string{"-step", "inventory", "-tenant-id", "1001", "-map", "1=1001", "-map", "a=b=1002", "-report-dir", dir})
	if !errors.Is(err, down) || opened != 1 {
		t.Fatalf("valid flags: %v (opened %d)", err, opened)
	}
}
