package mysqltest

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/nixuw/iam-go-sdk/tenantmig"
)

var ctx = context.Background()

// dsnFor returns the data source name of a database on the test server.
func dsnFor(t *testing.T, database string) string {
	t.Helper()
	raw := os.Getenv("TENANTMIG_MYSQL_DSN")
	if raw == "" {
		t.Skip("TENANTMIG_MYSQL_DSN is not set; run scripts/mysql-test.sh")
	}
	cfg, err := mysql.ParseDSN(raw)
	if err != nil {
		t.Fatalf("TENANTMIG_MYSQL_DSN: %v", err)
	}
	cfg.DBName = database
	return cfg.FormatDSN()
}

// newDatabase creates an empty database for one test and drops it at the
// end.
func newDatabase(t *testing.T) (*sql.DB, string) {
	t.Helper()
	admin, err := sql.Open("mysql", dsnFor(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name := "tenantmig_" + hex.EncodeToString(suffix)
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE `"+name+"` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"); err != nil {
		admin.Close()
		t.Fatalf("creating the test database: %v", err)
	}
	db, err := sql.Open("mysql", dsnFor(t, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		_, _ = admin.ExecContext(ctx, "DROP DATABASE `"+name+"`")
		admin.Close()
	})
	return db, name
}

func mustExec(t *testing.T, db *sql.DB, statements ...string) {
	t.Helper()
	for _, s := range statements {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// dump returns every row of the tables, in primary key order, as text.
func dump(t *testing.T, db *sql.DB, tables ...string) string {
	t.Helper()
	var b strings.Builder
	for _, table := range tables {
		rows, err := db.QueryContext(ctx, "SELECT * FROM `"+table+"` ORDER BY 1, 2")
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]sql.NullString, len(cols))
			dest := make([]any, len(cols))
			for i := range vals {
				dest[i] = &vals[i]
			}
			if err := rows.Scan(dest...); err != nil {
				t.Fatal(err)
			}
			b.WriteString(table)
			for i, v := range vals {
				if v.Valid {
					fmt.Fprintf(&b, " %s=%q", cols[i], v.String)
				} else {
					fmt.Fprintf(&b, " %s=NULL", cols[i])
				}
			}
			b.WriteString("\n")
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
	}
	return b.String()
}

// tenants returns the tenant column of a table by the first column, as
// text ("NULL" for NULL).
func tenants(t *testing.T, db *sql.DB, table, key string) map[string]string {
	t.Helper()
	rows, err := db.QueryContext(ctx, "SELECT CAST("+key+" AS CHAR), tenant_id FROM `"+table+"`")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k string
		var v sql.NullString
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		out[k] = "NULL"
		if v.Valid {
			out[k] = v.String
		}
	}
	return out
}

func table(t *testing.T, rep tenantmig.Report, name string) tenantmig.TableReport {
	t.Helper()
	for _, tr := range rep.Tables {
		if tr.Table == name {
			return tr
		}
	}
	t.Fatalf("the report has no table %s", name)
	return tenantmig.TableReport{}
}

func value(t *testing.T, tr tenantmig.TableReport, v string) tenantmig.ValueCount {
	t.Helper()
	for _, vc := range tr.Values {
		if vc.Value == v && !vc.Null {
			return vc
		}
	}
	t.Fatalf("table %s: the report does not list the old value %q: %+v", tr.Table, v, tr.Values)
	return tenantmig.ValueCount{}
}

// The schema of the main scenario: the three kinds of tenant column, and
// the values that must not be attached to a tenant by accident.
var schema = []string{
	// Old company column (number) → new tenant column.
	"CREATE TABLE orders (id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, company_id BIGINT NOT NULL DEFAULT 0, tenant_id BIGINT NULL, note VARCHAR(64) NOT NULL DEFAULT '')",
	"INSERT INTO orders (company_id, note) VALUES (1,'a'),(1,'b'),(1,'c'),(1,'d'),(1,'e'),(0,'no company'),(0,'no company'),(7,'another company'),(10,'not company 1')",
	// A string tenant column rewritten in place. The collation pads with
	// spaces and ignores case: '1 ' = '1' in an ordinary comparison.
	"CREATE TABLE sessions (id VARCHAR(36) NOT NULL PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL DEFAULT '')",
	"INSERT INTO sessions VALUES ('s01','1'),('s02','1'),('s03','1'),('s04','1'),('s05',''),('s06',''),('s07','2'),('s08',' 1'),('s09','1 '),('s10','01'),('s11','1001')",
	// No old column: ownership is new.
	"CREATE TABLE devices (id INT NOT NULL PRIMARY KEY, name VARCHAR(64) NOT NULL, tenant_id BIGINT NULL)",
	"INSERT INTO devices VALUES (1,'a',NULL),(2,'b',NULL),(3,'c',NULL),(4,'d',0)",
	// Old company column (text), composite primary key.
	"CREATE TABLE codes (app VARCHAR(32) NOT NULL, code VARCHAR(32) NOT NULL, company VARCHAR(32) NULL, tenant_id BIGINT NULL, PRIMARY KEY (app, code))",
	"INSERT INTO codes VALUES ('a','x','acme',NULL),('a','y','ACME',NULL),('b','x',NULL,NULL),('b','y','acme ',NULL)",
	// No old column, string tenant column with every kind of non-tenant.
	"CREATE TABLE nodes (id INT NOT NULL PRIMARY KEY, tenant_id VARCHAR(32) NULL)",
	"INSERT INTO nodes VALUES (1,NULL),(2,''),(3,'abc'),(4,'0'),(5,'1'),(6,'1001'),(7,'1002'),(8,'１００１')",
}

var (
	allTables = []string{"orders", "sessions", "devices", "codes", "nodes"}
	columns   = []tenantmig.Column{
		{Table: "orders", Old: "company_id", New: "tenant_id"},
		{Table: "sessions", Old: "tenant_id", New: "tenant_id", String: true},
		{Table: "devices", New: "tenant_id"},
		{Table: "codes", Old: "company", New: "tenant_id"},
		{Table: "nodes", New: "tenant_id", String: true},
	}
)

// Plan 7.4, items 4, 5 and 9: inventory, rewrite, verify; only rows whose
// old value was named are rewritten; the rest is listed and assigned by
// hand; every step leaves a record; a repeated rewrite changes nothing.
func TestThreeSteps(t *testing.T) {
	db, name := newDatabase(t)
	mustExec(t, db, schema...)
	dir := filepath.Join(t.TempDir(), "records")
	opt := tenantmig.Options{TenantID: 1001, Map: map[string]int64{"1": 1001, "acme": 1001}, ReportDir: dir}
	before := dump(t, db, allTables...)

	// ---- inventory ----
	inv, err := tenantmig.Inventory(ctx, db, columns, opt)
	if err != nil {
		t.Fatal(err)
	}
	if got := dump(t, db, allTables...); got != before {
		t.Fatal("the inventory changed data")
	}
	if inv.Step != "inventory" || inv.Database != name || inv.OK || inv.TenantID != 1001 || len(inv.Tables) != 5 {
		t.Fatalf("inventory: %+v", inv)
	}
	orders := table(t, inv, "orders")
	if orders.TotalRows != 9 || orders.Unassigned != 9 || orders.Unmapped != 4 || !slices.Equal(orders.PrimaryKey, []string{"id"}) {
		t.Fatalf("orders: %+v", orders)
	}
	if v := value(t, orders, "1"); v.Rows != 5 || v.TenantID != 1001 || v.Unassigned != 5 {
		t.Fatalf("orders, company 1: %+v", v)
	}
	if v := value(t, orders, "0"); v.Rows != 2 || v.TenantID != 0 {
		t.Fatalf("orders, company 0: %+v", v)
	}
	if v := value(t, orders, "10"); v.Rows != 1 || v.TenantID != 0 {
		t.Fatalf("orders, company 10 must not be taken for company 1: %+v", v)
	}
	var open []string
	for _, k := range orders.UnassignedKeys {
		open = append(open, k["id"])
	}
	if !slices.Equal(open, []string{"6", "7", "8", "9"}) {
		t.Fatalf("orders, rows that need a decision: %v", open)
	}
	sessions := table(t, inv, "sessions")
	if sessions.TotalRows != 11 || sessions.Unassigned != 9 || sessions.Unmapped != 5 {
		t.Fatalf("sessions: %+v", sessions)
	}
	if v := value(t, sessions, "1"); v.Rows != 4 || v.TenantID != 1001 {
		t.Fatalf("sessions, tenant \"1\" (exactly): %+v", v)
	}
	for _, lookalike := range []string{" 1", "1 ", "01", ""} {
		if v := value(t, sessions, lookalike); v.TenantID != 0 {
			t.Fatalf("sessions: %q was taken for \"1\": %+v", lookalike, v)
		}
	}
	if len(sessions.Unknown) != 1 || sessions.Unknown[0].Value != "2" || sessions.Unknown[0].Rows != 1 {
		t.Fatalf("sessions, tenants nobody named: %+v", sessions.Unknown)
	}
	if devices := table(t, inv, "devices"); devices.TotalRows != 4 || devices.Unassigned != 4 || devices.Unmapped != 0 || len(devices.Values) != 0 {
		t.Fatalf("devices: %+v", devices)
	}
	codes := table(t, inv, "codes")
	if codes.Unmapped != 3 || !slices.Equal(codes.PrimaryKey, []string{"app", "code"}) || len(codes.UnassignedKeys) != 3 || codes.UnassignedKeys[0]["app"] != "a" || codes.UnassignedKeys[0]["code"] != "y" {
		t.Fatalf("codes: %+v", codes)
	}
	if v := value(t, codes, "acme"); v.Rows != 1 || v.TenantID != 1001 {
		t.Fatalf("codes, company acme (exactly): %+v", v)
	}
	if v := value(t, codes, "ACME"); v.TenantID != 0 {
		t.Fatalf("codes: ACME was taken for acme: %+v", v)
	}
	nodes := table(t, inv, "nodes")
	if nodes.TotalRows != 8 || nodes.Unassigned != 6 || len(nodes.Unknown) != 1 || nodes.Unknown[0].Value != "1002" {
		t.Fatalf("nodes: %+v", nodes)
	}
	records(t, inv, dir, "inventory", "盘点", "orders", "不在对照里")
	if _, err := os.Stat(filepath.Join(dir, "inventory.baseline.json")); err != nil {
		t.Fatalf("the inventory left no baseline: %v", err)
	}

	// ---- rewrite: only what was named ----
	rw, err := tenantmig.Rewrite(ctx, db, columns, opt)
	if err != nil {
		t.Fatal(err)
	}
	orders = table(t, rw, "orders")
	if len(orders.Rewritten) != 2 || orders.Rewritten[0].Value != "1" || orders.Rewritten[0].Rows != 5 || orders.Rewritten[1].Rows != 0 || orders.Unassigned != 4 || orders.TotalRows != 9 {
		t.Fatalf("orders after the rewrite: %+v", orders)
	}
	got := tenants(t, db, "orders", "id")
	for id, want := range map[string]string{"1": "1001", "5": "1001", "6": "NULL", "7": "NULL", "8": "NULL", "9": "NULL"} {
		if got[id] != want {
			t.Errorf("orders %s: tenant %s, want %s", id, got[id], want)
		}
	}
	got = tenants(t, db, "sessions", "id")
	for id, want := range map[string]string{"s01": "1001", "s04": "1001", "s05": "", "s07": "2", "s08": " 1", "s09": "1 ", "s10": "01", "s11": "1001"} {
		if got[id] != want {
			t.Errorf("sessions %s: tenant %q, want %q", id, got[id], want)
		}
	}
	if d := table(t, rw, "devices"); d.Defaulted != 4 || d.Unassigned != 0 {
		t.Fatalf("devices after the rewrite: %+v", d)
	}
	got = tenants(t, db, "codes", "CONCAT(app, '/', code)")
	if got["a/x"] != "1001" || got["a/y"] != "NULL" || got["b/x"] != "NULL" || got["b/y"] != "NULL" {
		t.Fatalf("codes after the rewrite: %v", got)
	}
	got = tenants(t, db, "nodes", "id")
	for id, want := range map[string]string{"1": "1001", "2": "1001", "3": "1001", "4": "1001", "5": "1001", "6": "1001", "7": "1002", "8": "1001"} {
		if got[id] != want {
			t.Errorf("nodes %s: tenant %q, want %q", id, got[id], want)
		}
	}
	records(t, rw, dir, "rewrite", "改写", "sessions")

	// ---- verify: not yet ----
	ver, err := tenantmig.Verify(ctx, db, columns, opt)
	if !errors.Is(err, tenantmig.ErrVerifyFailed) || ver.OK {
		t.Fatalf("verification with rows left over: %v", err)
	}
	problems := strings.Join(ver.Problems, "\n")
	for _, want := range []string{
		"orders.tenant_id: 4 rows have no tenant",
		"sessions.tenant_id: 5 rows have no tenant",
		"sessions.tenant_id: 1 rows belong to the tenant 2",
		"codes.tenant_id: 3 rows have no tenant",
		"nodes.tenant_id: 1 rows belong to the tenant 1002",
	} {
		if !strings.Contains(problems, want) {
			t.Errorf("the verification does not report %q:\n%s", want, problems)
		}
	}
	if strings.Contains(problems, "devices") {
		t.Errorf("devices is complete:\n%s", problems)
	}
	records(t, ver, dir, "verify", "核对不通过", "问题")

	// ---- the rest, row by row ----
	opt.Assign = []tenantmig.RowAssignment{
		{Table: "orders", Key: map[string]string{"id": "6"}, TenantID: 1001},
		{Table: "orders", Key: map[string]string{"id": "7"}, TenantID: 1001},
		{Table: "orders", Key: map[string]string{"id": "8"}, TenantID: 1002},
		{Table: "orders", Key: map[string]string{"id": "9"}, TenantID: 1002},
		{Table: "sessions", Key: map[string]string{"id": "s05"}, TenantID: 1001},
		{Table: "sessions", Key: map[string]string{"id": "s06"}, TenantID: 1001},
		{Table: "sessions", Key: map[string]string{"id": "s07"}, TenantID: 1002},
		{Table: "sessions", Key: map[string]string{"id": "s08"}, TenantID: 1001},
		{Table: "sessions", Key: map[string]string{"id": "s09"}, TenantID: 1001},
		{Table: "sessions", Column: "tenant_id", Key: map[string]string{"id": "s10"}, TenantID: 1001},
		{Table: "codes", Key: map[string]string{"app": "a", "code": "y"}, TenantID: 1002},
		{Table: "codes", Key: map[string]string{"app": "b", "code": "x"}, TenantID: 1001},
		{Table: "codes", Key: map[string]string{"app": "b", "code": "y"}, TenantID: 1001},
		{Table: "nodes", Key: map[string]string{"id": "7"}, TenantID: 1002},
	}
	rw, err = tenantmig.Rewrite(ctx, db, columns, opt)
	if err != nil {
		t.Fatal(err)
	}
	if o, s, c := table(t, rw, "orders"), table(t, rw, "sessions"), table(t, rw, "codes"); o.Assigned != 4 || s.Assigned != 6 || c.Assigned != 3 ||
		o.Unassigned+s.Unassigned+c.Unassigned != 0 || o.Rewritten[0].Rows != 0 {
		t.Fatalf("second rewrite: orders %+v, sessions %+v, codes %+v", o, s, c)
	}
	ver, err = tenantmig.Verify(ctx, db, columns, opt)
	if err != nil || !ver.OK || len(ver.Problems) != 0 {
		t.Fatalf("verification after the assignments: %v, %v", err, ver.Problems)
	}
	for _, tr := range ver.Tables {
		if !tr.HasBaseline || tr.BaselineRows != tr.TotalRows || tr.Unassigned != 0 {
			t.Errorf("verified table: %+v", tr)
		}
	}
	records(t, ver, dir, "verify", "核对通过")
	got = tenants(t, db, "orders", "id")
	if got["6"] != "1001" || got["8"] != "1002" || got["9"] != "1002" {
		t.Fatalf("orders after the assignments: %v", got)
	}
	got = tenants(t, db, "sessions", "id")
	if got["s07"] != "1002" || got["s09"] != "1001" || got["s05"] != "1001" || got["s01"] != "1001" {
		t.Fatalf("sessions after the assignments: %v", got)
	}
	// The old column is still there, untouched.
	var companies int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM orders WHERE company_id = 1").Scan(&companies); err != nil || companies != 5 {
		t.Fatalf("the old column changed: %d, %v", companies, err)
	}

	// ---- again: the same result ----
	done := dump(t, db, allTables...)
	rw, err = tenantmig.Rewrite(ctx, db, columns, opt)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range rw.Tables {
		changed := tr.Assigned + tr.Defaulted
		for _, v := range tr.Rewritten {
			changed += v.Rows
		}
		if changed != 0 {
			t.Errorf("a repeated rewrite changed %d rows of %s", changed, tr.Table)
		}
	}
	if got := dump(t, db, allTables...); got != done {
		t.Fatal("a repeated rewrite changed data")
	}
	if _, err = tenantmig.Verify(ctx, db, columns, opt); err != nil {
		t.Fatalf("verification after the repeated rewrite: %v", err)
	}
	// Every run left its records.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1+2*7 {
		t.Fatalf("%d files in the report directory, want the baseline and two per run", len(entries))
	}
}

// records checks the two records of a step.
func records(t *testing.T, rep tenantmig.Report, dir, step string, want ...string) {
	t.Helper()
	if len(rep.Files) != 2 || !strings.HasSuffix(rep.Files[0], ".json") || !strings.HasSuffix(rep.Files[1], ".txt") ||
		filepath.Dir(rep.Files[0]) != dir || !strings.HasPrefix(filepath.Base(rep.Files[0]), step+"-") {
		t.Fatalf("records of %s: %v", step, rep.Files)
	}
	raw, err := os.ReadFile(rep.Files[0])
	if err != nil {
		t.Fatal(err)
	}
	var back tenantmig.Report
	if err := json.Unmarshal(raw, &back); err != nil || back.Step != step || len(back.Tables) != len(rep.Tables) || back.TenantID != rep.TenantID {
		t.Fatalf("the JSON record of %s cannot be read back: %v", step, err)
	}
	text, err := os.ReadFile(rep.Files[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		if !bytes.Contains(text, []byte(w)) {
			t.Errorf("the text record of %s lacks %q:\n%s", step, w, text)
		}
	}
}

// Acceptance G01 against a real database: without a tenant ID not one row
// changes, whichever way the migration is started.
func TestNoTenantIDChangesNothing(t *testing.T) {
	db, name := newDatabase(t)
	mustExec(t, db, schema...)
	before := dump(t, db, allTables...)
	dir := filepath.Join(t.TempDir(), "records")
	for _, id := range []int64{0, 1} {
		for _, step := range []func(context.Context, *sql.DB, []tenantmig.Column, tenantmig.Options) (tenantmig.Report, error){tenantmig.Inventory, tenantmig.Rewrite, tenantmig.Verify} {
			if _, err := step(ctx, db, columns, tenantmig.Options{TenantID: id, Map: map[string]int64{"1": 1001}, ReportDir: dir}); !errors.Is(err, tenantmig.ErrTenantIDRequired) {
				t.Fatalf("tenant ID %d: %v", id, err)
			}
		}
	}
	opened := 0
	cmd := tenantmig.Command{
		Columns: columns,
		Open:    func(context.Context) (*sql.DB, error) { opened++; return sql.Open("mysql", dsnFor(t, name)) },
		Stdout:  &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}
	for _, args := range [][]string{
		{"-step", "rewrite", "-map", "1=1001", "-report-dir", dir},
		{"-step", "rewrite", "-tenant-id", "1", "-map", "1=1001", "-report-dir", dir},
		{"-step", "rewrite", "-tenant-id", "", "-map", "1=1001", "-report-dir", dir},
	} {
		if err := cmd.Run(ctx, args); err == nil {
			t.Fatalf("%v: accepted", args)
		}
	}
	if opened != 0 {
		t.Fatal("the command opened the database without a tenant ID")
	}
	if got := dump(t, db, allTables...); got != before {
		t.Fatal("data changed without a tenant ID")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("records were written without a tenant ID")
	}
}

// Plan 7.4-9: a rewrite that fails half-way is run again and ends in the
// same state as one that never failed.
func TestRerunAfterFailure(t *testing.T) {
	setup := []string{
		"CREATE TABLE a (id INT NOT NULL PRIMARY KEY, company_id INT NOT NULL, tenant_id BIGINT NULL)",
		"INSERT INTO a VALUES (1,1,NULL),(2,1,NULL),(3,1,NULL)",
		"CREATE TABLE b (id INT NOT NULL PRIMARY KEY, company_id INT NOT NULL)",
		"INSERT INTO b VALUES (1,1),(2,1)",
		"CREATE TABLE c (id INT NOT NULL PRIMARY KEY, tenant_id BIGINT NULL)",
		"INSERT INTO c VALUES (1,NULL),(2,NULL)",
	}
	cols := []tenantmig.Column{
		{Table: "a", Old: "company_id", New: "tenant_id"},
		{Table: "b", Old: "company_id", New: "tenant_id"},
		{Table: "c", New: "tenant_id"},
	}
	addColumn := "ALTER TABLE b ADD COLUMN tenant_id BIGINT NULL"

	// The run that never fails.
	clean, _ := newDatabase(t)
	mustExec(t, clean, setup...)
	mustExec(t, clean, addColumn)
	opt := tenantmig.Options{TenantID: 1001, Map: map[string]int64{"1": 1001}, ReportDir: t.TempDir()}
	for _, step := range []func(context.Context, *sql.DB, []tenantmig.Column, tenantmig.Options) (tenantmig.Report, error){tenantmig.Inventory, tenantmig.Rewrite, tenantmig.Verify} {
		if _, err := step(ctx, clean, cols, opt); err != nil {
			t.Fatal(err)
		}
	}
	want := dump(t, clean, "a", "b", "c")

	// The run that fails at the second table: its tenant column is missing.
	db, _ := newDatabase(t)
	mustExec(t, db, setup...)
	opt.ReportDir = t.TempDir()
	inv, err := tenantmig.Inventory(ctx, db, cols, opt)
	if err != nil {
		t.Fatal(err)
	}
	if b := table(t, inv, "b"); !b.NewColumnMissing || b.Unassigned != 2 || inv.OK {
		t.Fatalf("inventory before the column exists: %+v", b)
	}
	if _, err := tenantmig.Rewrite(ctx, db, cols, opt); err == nil {
		t.Fatal("a rewrite into a column that does not exist succeeded")
	}
	half := dump(t, db, "a", "c")
	if !strings.Contains(half, `a id="1" company_id="1" tenant_id="1001"`) || !strings.Contains(half, `c id="1" tenant_id=NULL`) {
		t.Fatalf("state after the failure (first table done, third not started):\n%s", half)
	}
	if _, err := tenantmig.Verify(ctx, db, cols, opt); !errors.Is(err, tenantmig.ErrVerifyFailed) {
		t.Fatalf("verification of the half-done state: %v", err)
	}
	// Repaired and run again.
	mustExec(t, db, addColumn)
	if _, err := tenantmig.Rewrite(ctx, db, cols, opt); err != nil {
		t.Fatal(err)
	}
	if _, err := tenantmig.Verify(ctx, db, cols, opt); err != nil {
		t.Fatal(err)
	}
	if got := dump(t, db, "a", "b", "c"); got != want {
		t.Fatalf("the repeated run ended in another state:\n%s\nwant:\n%s", got, want)
	}
}

// Plan 7.4-4: the number of rows before and after must be the same.
func TestVerifyComparesWithTheInventory(t *testing.T) {
	db, _ := newDatabase(t)
	mustExec(t, db,
		"CREATE TABLE devices (id INT NOT NULL PRIMARY KEY, tenant_id BIGINT NULL)",
		"INSERT INTO devices VALUES (1,NULL),(2,NULL),(3,NULL)")
	cols := []tenantmig.Column{{Table: "devices", New: "tenant_id"}}
	dir := t.TempDir()
	opt := tenantmig.Options{TenantID: 1001, ReportDir: dir}
	if _, err := tenantmig.Inventory(ctx, db, cols, opt); err != nil {
		t.Fatal(err)
	}
	if _, err := tenantmig.Rewrite(ctx, db, cols, opt); err != nil {
		t.Fatal(err)
	}
	if _, err := tenantmig.Verify(ctx, db, cols, opt); err != nil {
		t.Fatal(err)
	}
	// A row appears, with a perfectly good tenant.
	mustExec(t, db, "INSERT INTO devices VALUES (4,1001)")
	rep, err := tenantmig.Verify(ctx, db, cols, opt)
	if !errors.Is(err, tenantmig.ErrVerifyFailed) || !strings.Contains(strings.Join(rep.Problems, "\n"), "3 rows at the inventory, 4 now") {
		t.Fatalf("a table that gained a row: %v, %v", err, rep.Problems)
	}
	// A second inventory does not make the new count the baseline.
	if _, err := tenantmig.Inventory(ctx, db, cols, opt); err != nil {
		t.Fatal(err)
	}
	if _, err := tenantmig.Verify(ctx, db, cols, opt); !errors.Is(err, tenantmig.ErrVerifyFailed) {
		t.Fatalf("a second inventory replaced the baseline: %v", err)
	}
	// Rows vanish.
	mustExec(t, db, "DELETE FROM devices WHERE id IN (1, 4)")
	rep, err = tenantmig.Verify(ctx, db, cols, opt)
	if !errors.Is(err, tenantmig.ErrVerifyFailed) || !strings.Contains(strings.Join(rep.Problems, "\n"), "3 rows at the inventory, 2 now") {
		t.Fatalf("a table that lost a row: %v, %v", err, rep.Problems)
	}
	// A table that the inventory never saw cannot be verified.
	mustExec(t, db, "CREATE TABLE late (id INT NOT NULL PRIMARY KEY, tenant_id BIGINT NULL)")
	more := append(cols, tenantmig.Column{Table: "late", New: "tenant_id"})
	if _, err := tenantmig.Rewrite(ctx, db, more, opt); err == nil {
		t.Fatal("a rewrite of a table without inventory succeeded")
	}
	rep, err = tenantmig.Verify(ctx, db, more, opt)
	if !errors.Is(err, tenantmig.ErrVerifyFailed) || !strings.Contains(strings.Join(rep.Problems, "\n"), "table late: the report directory has no inventory") {
		t.Fatalf("a table without inventory: %v, %v", err, rep.Problems)
	}
	// The records of one database are not mixed with those of another.
	other, _ := newDatabase(t)
	mustExec(t, other, "CREATE TABLE devices (id INT NOT NULL PRIMARY KEY, tenant_id BIGINT NULL)")
	if _, err := tenantmig.Inventory(ctx, other, cols, opt); err == nil || !strings.Contains(err.Error(), "one directory per database") {
		t.Fatalf("the report directory of another database was accepted: %v", err)
	}
	// What is not there is said plainly.
	if _, err := tenantmig.Inventory(ctx, db, []tenantmig.Column{{Table: "nowhere", New: "tenant_id"}}, tenantmig.Options{TenantID: 1001, ReportDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("inventory of a missing table: %v", err)
	}
	if _, err := tenantmig.Inventory(ctx, db, []tenantmig.Column{{Table: "devices", Old: "company_id", New: "tenant_id"}}, tenantmig.Options{TenantID: 1001, ReportDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "no column company_id") {
		t.Fatalf("inventory of a missing old column: %v", err)
	}
}

// An assignment that does not select exactly one row stops the rewrite
// before the first row is changed.
func TestAssignmentsSelectOneRow(t *testing.T) {
	db, _ := newDatabase(t)
	mustExec(t, db,
		"CREATE TABLE orders (id BIGINT UNSIGNED NOT NULL PRIMARY KEY, company_id INT NOT NULL, kind VARCHAR(16) NOT NULL, tenant_id BIGINT NULL)",
		"INSERT INTO orders VALUES (1,1,'x',NULL),(2,0,'y',NULL),(3,0,'y',NULL),(18446744073709551615,0,'z',NULL)")
	cols := []tenantmig.Column{{Table: "orders", Old: "company_id", New: "tenant_id"}}
	dir := t.TempDir()
	opt := tenantmig.Options{TenantID: 1001, Map: map[string]int64{"1": 1001}, ReportDir: dir}
	if _, err := tenantmig.Inventory(ctx, db, cols, opt); err != nil {
		t.Fatal(err)
	}
	before := dump(t, db, "orders")
	for name, key := range map[string]map[string]string{
		"no such row":                  {"id": "99"},
		"two rows":                     {"kind": "y"},
		"not a value of the key":       {"id": "2 OR 1=1"},
		"number with trailing garbage": {"id": "2x"},
		"no such column":               {"order_id": "2"},
		"text that only looks equal":   {"kind": "Y"},
	} {
		opt.Assign = []tenantmig.RowAssignment{{Table: "orders", Key: map[string]string{"id": "2"}, TenantID: 1001}, {Table: "orders", Key: key, TenantID: 1001}}
		if _, err := tenantmig.Rewrite(ctx, db, cols, opt); err == nil {
			t.Errorf("%s: the rewrite ran", name)
		}
		if got := dump(t, db, "orders"); got != before {
			t.Fatalf("%s: rows changed although the rewrite was refused", name)
		}
	}
	opt.Assign = []tenantmig.RowAssignment{
		{Table: "orders", Key: map[string]string{"id": "2"}, TenantID: 1001},
		{Table: "orders", Key: map[string]string{"id": "3", "kind": "y"}, TenantID: 1002},
		{Table: "orders", Key: map[string]string{"id": "18446744073709551615"}, TenantID: 1002},
		// An assignment wins over the mapping of the row's old value.
		{Table: "orders", Key: map[string]string{"kind": "x"}, TenantID: 1003},
	}
	if _, err := tenantmig.Rewrite(ctx, db, cols, opt); err != nil {
		t.Fatal(err)
	}
	got := tenants(t, db, "orders", "id")
	if got["1"] != "1003" || got["2"] != "1001" || got["3"] != "1002" || got["18446744073709551615"] != "1002" {
		t.Fatalf("after the assignments: %v", got)
	}
	if _, err := tenantmig.Verify(ctx, db, cols, opt); err != nil {
		t.Fatal(err)
	}
	// Verified with other arguments, the tenants nobody named show up.
	opt.Assign = nil
	rep, err := tenantmig.Verify(ctx, db, cols, opt)
	if !errors.Is(err, tenantmig.ErrVerifyFailed) || len(table(t, rep, "orders").Unknown) != 2 {
		t.Fatalf("verification without the assignments: %v, %+v", err, rep.Problems)
	}
}

// The command, as a system wraps it.
func TestCommand(t *testing.T) {
	db, name := newDatabase(t)
	mustExec(t, db,
		"CREATE TABLE runs (id INT NOT NULL PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL DEFAULT '')",
		"INSERT INTO runs VALUES (1,'1'),(2,'1'),(3,'')",
		"CREATE TABLE tasks (id INT NOT NULL PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL DEFAULT '')",
		"INSERT INTO tasks VALUES (1,'1')",
		"CREATE TABLE settings (name VARCHAR(32) NOT NULL PRIMARY KEY, value VARCHAR(32))",
		"CREATE VIEW runs_view AS SELECT id, tenant_id FROM runs")
	if tables, err := tenantmig.TablesWithColumn(ctx, db, "tenant_id"); err != nil || !slices.Equal(tables, []string{"runs", "tasks"}) {
		t.Fatalf("TablesWithColumn: %v, %v", tables, err)
	}
	if _, err := tenantmig.TablesWithColumn(ctx, db, "tenant_id; --"); err == nil {
		t.Fatal("TablesWithColumn accepted SQL as a column name")
	}
	dir := filepath.Join(t.TempDir(), "records")
	var out bytes.Buffer
	cmd := tenantmig.Command{
		Name: "example-service tenant-migrate",
		ColumnsFunc: func(ctx context.Context, db *sql.DB) ([]tenantmig.Column, error) {
			tables, err := tenantmig.TablesWithColumn(ctx, db, "tenant_id")
			var cols []tenantmig.Column
			for _, table := range tables {
				cols = append(cols, tenantmig.Column{Table: table, Old: "tenant_id", New: "tenant_id", String: true})
			}
			return cols, err
		},
		Open:   func(context.Context) (*sql.DB, error) { return sql.Open("mysql", dsnFor(t, name)) },
		Stdout: &out, Stderr: &bytes.Buffer{},
	}
	run := func(args ...string) (string, error) {
		t.Helper()
		out.Reset()
		err := cmd.Run(ctx, append(args, "-tenant-id", "1001", "-map", "1=1001", "-report-dir", dir))
		return out.String(), err
	}
	text, err := run("-step", "inventory")
	if err != nil || !strings.Contains(text, "盘点") || !strings.Contains(text, "表 runs：原地改写 tenant_id（字符串列）") || !strings.Contains(text, "id=3") || !strings.Contains(text, "记录：") {
		t.Fatalf("inventory: %v\n%s", err, text)
	}
	// A rewrite before... the inventory exists, so it runs.
	if text, err = run("-step", "rewrite"); err != nil || !strings.Contains(text, `旧值 "1" → 1001 共 2 行`) {
		t.Fatalf("rewrite: %v\n%s", err, text)
	}
	if text, err = run("-step", "verify"); !errors.Is(err, tenantmig.ErrVerifyFailed) || !strings.Contains(text, "核对不通过") {
		t.Fatalf("verify with a row left over: %v\n%s", err, text)
	}
	rows := filepath.Join(t.TempDir(), "rows.json")
	if err := os.WriteFile(rows, []byte(`[{"table":"runs","key":{"id":"3"},"tenant_id":1001}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = run("-step", "rewrite", "-assign", rows); err != nil {
		t.Fatalf("rewrite with assignments: %v", err)
	}
	if text, err = run("-step", "verify", "-assign", rows); err != nil || !strings.Contains(text, "核对通过") {
		t.Fatalf("verify: %v\n%s", err, text)
	}
	if got := tenants(t, db, "runs", "id"); got["1"] != "1001" || got["3"] != "1001" {
		t.Fatalf("runs: %v", got)
	}
}
