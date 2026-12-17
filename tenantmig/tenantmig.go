package tenantmig

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrTenantIDRequired reports that no tenant ID was given, or one that IAM
// never assigns (0, 1, negative). Nothing has been executed.
var ErrTenantIDRequired = errors.New("tenantmig: a tenant ID greater than 1 is required")

// ErrVerifyFailed reports that Verify found rows without a tenant, rows of
// an unknown tenant, or a table whose number of rows changed since the
// inventory. The report says which.
var ErrVerifyFailed = errors.New("tenantmig: verification failed")

// Column names one tenant column of one table and where its values come
// from. A table with two tenant columns is two Columns.
type Column struct {
	// Table is the table.
	Table string
	// Old is the column that holds the old company or tenant value. Empty
	// means there is none: the table gets its ownership for the first time,
	// and every row without a tenant gets Options.TenantID.
	Old string
	// New is the column the tenant ID is written to. It may be the same
	// column as Old: the value is then rewritten in place.
	New string
	// String says that New is a string column: tenant IDs are written and
	// read as decimal text.
	String bool
}

// RowAssignment gives one row its tenant by hand.
type RowAssignment struct {
	// Table is the table of the row. It must be one of the Columns.
	Table string `json:"table"`
	// Column is the tenant column to write, the New of a Column. It may be
	// left out when the table has only one.
	Column string `json:"column,omitempty"`
	// Key identifies the row: column name → value, normally the primary
	// key. It must select exactly one row.
	Key map[string]string `json:"key"`
	// TenantID is the tenant of the row.
	TenantID int64 `json:"tenant_id"`
}

// Options are the arguments of a step. The three steps of one migration are
// run with the same Options.
type Options struct {
	// TenantID is the tenant that rows of tables without an old column are
	// attached to. Required; a value of 1 or less fails before anything is
	// executed.
	TenantID int64
	// Map says which old value becomes which tenant ID. Only rows whose old
	// value is exactly one of the keys are rewritten. The keys "" and "0"
	// are refused: such rows are assigned by hand.
	Map map[string]int64
	// Assign gives single rows their tenant. It wins over Map.
	Assign []RowAssignment
	// ReportDir is the directory the records are written to. Required. Use
	// one directory per database for the whole migration: Verify compares
	// with the inventory it finds there.
	ReportDir string
}

// The steps.
const (
	StepInventory = "inventory"
	StepRewrite   = "rewrite"
	StepVerify    = "verify"
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9_$]+$`)

func quote(name string) string { return "`" + name + "`" }

// plan is a validated set of arguments.
type plan struct {
	cols   []Column
	opt    Options
	step   string           // the step being run
	keys   []string         // the keys of Map, sorted
	known  map[string]bool  // decimal text of every tenant ID this migration writes
	assign map[int][]assign // per index of cols
}

type assign struct {
	key      []string // column names, sorted
	values   []string
	tenantID int64
}

// validate checks everything that can be checked without the database. It
// is the first thing every step does.
func validate(cols []Column, opt Options) (*plan, error) {
	if opt.TenantID <= 1 {
		return nil, ErrTenantIDRequired
	}
	if strings.TrimSpace(opt.ReportDir) == "" {
		return nil, errors.New("tenantmig: a report directory is required")
	}
	if len(cols) == 0 {
		return nil, errors.New("tenantmig: no columns to migrate")
	}
	p := &plan{cols: cols, opt: opt, known: map[string]bool{strconv.FormatInt(opt.TenantID, 10): true}, assign: map[int][]assign{}}
	seen := map[string]bool{}
	inPlace := false
	for _, c := range cols {
		switch {
		case !identifier.MatchString(c.Table):
			return nil, fmt.Errorf("tenantmig: %q is not a table name", c.Table)
		case !identifier.MatchString(c.New):
			return nil, fmt.Errorf("tenantmig: table %s: %q is not a column name", c.Table, c.New)
		case c.Old != "" && !identifier.MatchString(c.Old):
			return nil, fmt.Errorf("tenantmig: table %s: %q is not a column name", c.Table, c.Old)
		case seen[c.Table+"."+c.New]:
			return nil, fmt.Errorf("tenantmig: column %s.%s is listed twice", c.Table, c.New)
		}
		seen[c.Table+"."+c.New] = true
		inPlace = inPlace || c.Old == c.New
	}
	for key, id := range opt.Map {
		if id <= 1 {
			return nil, fmt.Errorf("tenantmig: the old value %q is mapped to %d, which is not a tenant ID", key, id)
		}
		if strings.TrimSpace(key) == "" || strings.TrimSpace(key) == "0" {
			return nil, fmt.Errorf("tenantmig: the old value %q cannot be mapped: rows without a value are assigned one by one", key)
		}
		p.keys = append(p.keys, key)
		p.known[strconv.FormatInt(id, 10)] = true
	}
	sort.Strings(p.keys)
	for n, a := range opt.Assign {
		where := fmt.Sprintf("tenantmig: assignment %d (table %s)", n+1, a.Table)
		if a.TenantID <= 1 {
			return nil, fmt.Errorf("%s: %d is not a tenant ID", where, a.TenantID)
		}
		at := -1
		for i, c := range cols {
			if c.Table != a.Table || (a.Column != "" && c.New != a.Column) {
				continue
			}
			if at >= 0 {
				return nil, fmt.Errorf("%s: the table has several tenant columns; name one", where)
			}
			at = i
		}
		if at < 0 {
			return nil, fmt.Errorf("%s: no such table or tenant column in this migration", where)
		}
		if len(a.Key) == 0 {
			return nil, fmt.Errorf("%s: the key of the row is missing", where)
		}
		row := assign{tenantID: a.TenantID}
		for name := range a.Key {
			if !identifier.MatchString(name) {
				return nil, fmt.Errorf("%s: %q is not a column name", where, name)
			}
			row.key = append(row.key, name)
		}
		sort.Strings(row.key)
		for _, name := range row.key {
			row.values = append(row.values, a.Key[name])
		}
		p.assign[at] = append(p.assign[at], row)
		p.known[strconv.FormatInt(a.TenantID, 10)] = true
	}
	// With a column rewritten in place, an old value that is also one of
	// the new tenant IDs would be rewritten again by the next run.
	if inPlace {
		for _, key := range p.keys {
			if p.known[key] && strconv.FormatInt(opt.Map[key], 10) != key {
				return nil, fmt.Errorf("tenantmig: the old value %q is itself a tenant ID of this migration; a column rewritten in place could not be migrated twice with the same result", key)
			}
		}
	}
	return p, nil
}

// valid is the SQL condition "the tenant column holds a tenant ID": not
// NULL, not 0, not 1, not empty, and for a string column a positive decimal
// number without sign, spaces or leading zero.
func valid(c Column) string {
	col := quote(c.New)
	if c.String {
		return "(" + col + " IS NOT NULL AND CHAR_LENGTH(" + col + ") BETWEEN 1 AND 19 AND " + col + " NOT REGEXP '[^0-9]' AND LEFT(" + col + ", 1) <> '0' AND " + col + " <> '1')"
	}
	return "(" + col + " IS NOT NULL AND " + col + " > 1)"
}

// unassigned is the negation of valid, true for NULL as well.
func unassigned(c Column) string {
	col := quote(c.New)
	if c.String {
		return "(" + col + " IS NULL OR NOT " + valid(c) + ")"
	}
	return "(" + col + " IS NULL OR " + col + " <= 1)"
}

// same is the SQL condition "the column holds exactly this text", compared
// byte by byte: no collation, no padding, no conversion of the argument.
func same(column string) string {
	return "CAST(" + quote(column) + " AS BINARY) = CAST(? AS BINARY)"
}

// notMapped is the SQL condition "the old value is none of the keys of
// Map", with its arguments.
func (p *plan) notMapped(c Column) (string, []any) {
	if len(p.keys) == 0 {
		return "TRUE", nil
	}
	parts := make([]string, 0, len(p.keys))
	args := make([]any, 0, len(p.keys))
	for _, key := range p.keys {
		parts = append(parts, "NOT "+same(c.Old))
		args = append(args, key)
	}
	return "(" + quote(c.Old) + " IS NULL OR (" + strings.Join(parts, " AND ") + "))", args
}

// Inventory looks at every column and changes nothing: how many rows the
// table has, which old values there are and how many rows have each, which
// of them the Map covers, and which rows nobody has given a tenant yet. The
// first inventory of a report directory also becomes the baseline that
// Verify compares the number of rows with.
//
// Inventory may run before the tenant column exists; the report says so.
func Inventory(ctx context.Context, db *sql.DB, cols []Column, opt Options) (Report, error) {
	p, err := validate(cols, opt)
	if err != nil {
		return Report{}, err
	}
	rep, err := p.start(ctx, db, StepInventory)
	if err != nil {
		return rep, err
	}
	for i := range p.cols {
		t, err := p.inspect(ctx, db, i)
		if err != nil {
			return rep, err
		}
		rep.Tables = append(rep.Tables, t)
	}
	rep.OK = true
	for _, t := range rep.Tables {
		if t.Unmapped > 0 || len(t.Unknown) > 0 || t.NewColumnMissing {
			rep.OK = false
		}
	}
	if err := mergeBaseline(opt.ReportDir, rep); err != nil {
		return rep, err
	}
	return p.finish(rep)
}

// Rewrite writes the tenant IDs: first the rows assigned by hand, then the
// rows whose old value is a key of Map, then, for tables without an old
// column, every row that has no tenant yet. Rows it has no instruction for
// are left alone and counted in the report. Running it again changes
// nothing more.
//
// Rewrite needs the inventory of the same report directory, and refuses to
// start when an assignment does not select exactly one row.
func Rewrite(ctx context.Context, db *sql.DB, cols []Column, opt Options) (Report, error) {
	p, err := validate(cols, opt)
	if err != nil {
		return Report{}, err
	}
	base, err := readBaseline(opt.ReportDir)
	if err != nil {
		return Report{}, err
	}
	for _, c := range cols {
		if _, ok := base.Tables[c.Table]; !ok {
			return Report{}, fmt.Errorf("tenantmig: the report directory has no inventory of table %s; run the inventory step first", c.Table)
		}
	}
	rep, err := p.start(ctx, db, StepRewrite)
	if err != nil {
		return rep, err
	}
	// Every assignment is checked before the first row is changed.
	lookups := map[int][]lookup{}
	for i := range p.cols {
		c := p.cols[i]
		if len(p.assign[i]) == 0 {
			continue
		}
		types, err := columnTypes(ctx, db, c.Table)
		if err != nil {
			return rep, err
		}
		for _, a := range p.assign[i] {
			l, err := newLookup(c, a, types)
			if err != nil {
				return rep, err
			}
			var n int64
			if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+quote(c.Table)+" WHERE "+l.where, l.args...).Scan(&n); err != nil {
				return rep, fmt.Errorf("tenantmig: table %s: looking up an assigned row: %w", c.Table, err)
			}
			if n != 1 {
				return rep, fmt.Errorf("tenantmig: table %s: the assignment with the key %s selects %d rows, not one", c.Table, describeKey(a), n)
			}
			lookups[i] = append(lookups[i], l)
		}
	}
	for i := range p.cols {
		c := p.cols[i]
		t := TableReport{Table: c.Table, Old: c.Old, New: c.New, String: c.String, BaselineRows: base.Tables[c.Table], HasBaseline: true}
		if t.RowsBefore, err = count(ctx, db, c, ""); err != nil {
			return rep, err
		}
		table := quote(c.Table)
		for _, l := range lookups[i] {
			n, err := exec(ctx, db, "UPDATE "+table+" SET "+quote(c.New)+" = ? WHERE "+l.where, append([]any{p.value(c, l.tenantID)}, l.args...)...)
			if err != nil {
				return rep, fmt.Errorf("tenantmig: table %s: writing an assigned row: %w", c.Table, err)
			}
			t.Assigned += n
		}
		switch {
		case c.Old == "":
			n, err := exec(ctx, db, "UPDATE "+table+" SET "+quote(c.New)+" = ? WHERE "+unassigned(c), p.value(c, opt.TenantID))
			if err != nil {
				return rep, fmt.Errorf("tenantmig: table %s: %w", c.Table, err)
			}
			t.Defaulted = n
		default:
			for _, key := range p.keys {
				where := same(c.Old)
				if c.Old != c.New {
					// Only rows that have no tenant yet: an assignment by
					// hand stays, and a second run finds nothing to do.
					where += " AND " + unassigned(c)
				}
				n, err := exec(ctx, db, "UPDATE "+table+" SET "+quote(c.New)+" = ? WHERE "+where, p.value(c, opt.Map[key]), key)
				if err != nil {
					return rep, fmt.Errorf("tenantmig: table %s: %w", c.Table, err)
				}
				t.Rewritten = append(t.Rewritten, ValueCount{Value: key, Rows: n, TenantID: opt.Map[key]})
			}
		}
		after, err := p.inspect(ctx, db, i)
		if err != nil {
			return rep, err
		}
		t.TotalRows, t.Unassigned, t.UnassignedKeys, t.PrimaryKey, t.Unknown = after.TotalRows, after.Unassigned, after.UnassignedKeys, after.PrimaryKey, after.Unknown
		if t.TotalRows != t.RowsBefore {
			rep.Problems = append(rep.Problems, fmt.Sprintf("table %s had %d rows before the rewrite and %d after: something else is writing to the database", c.Table, t.RowsBefore, t.TotalRows))
		}
		rep.Tables = append(rep.Tables, t)
	}
	rep.OK = len(rep.Problems) == 0
	return p.finish(rep)
}

// Verify checks the result and changes nothing. For every column: no row
// without a tenant (NULL, 0, 1, empty, not a number), no row whose tenant is
// not one this migration knows (Options.TenantID, the values of Map, the
// tenants of Assign), and as many rows in the table as at the inventory. If
// anything is wrong the error matches ErrVerifyFailed, the report lists what,
// and the next step of the migration must not start.
func Verify(ctx context.Context, db *sql.DB, cols []Column, opt Options) (Report, error) {
	p, err := validate(cols, opt)
	if err != nil {
		return Report{}, err
	}
	base, err := readBaseline(opt.ReportDir)
	if err != nil {
		return Report{}, err
	}
	rep, err := p.start(ctx, db, StepVerify)
	if err != nil {
		return rep, err
	}
	for i := range p.cols {
		t, err := p.inspect(ctx, db, i)
		if err != nil {
			return rep, err
		}
		name := t.Table + "." + t.New
		t.BaselineRows, t.HasBaseline = base.Tables[t.Table], false
		if _, ok := base.Tables[t.Table]; ok {
			t.HasBaseline = true
		}
		switch {
		case t.NewColumnMissing:
			rep.Problems = append(rep.Problems, fmt.Sprintf("%s: the tenant column does not exist", name))
		default:
			if t.Unassigned > 0 {
				rep.Problems = append(rep.Problems, fmt.Sprintf("%s: %d rows have no tenant", name, t.Unassigned))
			}
			for _, v := range t.Unknown {
				rep.Problems = append(rep.Problems, fmt.Sprintf("%s: %d rows belong to the tenant %s, which this migration does not know", name, v.Rows, v.Value))
			}
		}
		switch {
		case !t.HasBaseline:
			rep.Problems = append(rep.Problems, fmt.Sprintf("table %s: the report directory has no inventory to compare the number of rows with", t.Table))
		case t.BaselineRows != t.TotalRows:
			rep.Problems = append(rep.Problems, fmt.Sprintf("table %s: %d rows at the inventory, %d now", t.Table, t.BaselineRows, t.TotalRows))
		}
		rep.Tables = append(rep.Tables, t)
	}
	rep.OK = len(rep.Problems) == 0
	rep, err = p.finish(rep)
	if err != nil {
		return rep, err
	}
	if !rep.OK {
		return rep, fmt.Errorf("%w: %d problems, the first: %s", ErrVerifyFailed, len(rep.Problems), rep.Problems[0])
	}
	return rep, nil
}

// start opens a report and learns the name of the database.
func (p *plan) start(ctx context.Context, db *sql.DB, step string) (Report, error) {
	p.step = step
	rep := Report{Step: step, TenantID: p.opt.TenantID, Map: p.opt.Map, Assignments: len(p.opt.Assign), StartedAt: time.Now().UTC()}
	if db == nil {
		return rep, errors.New("tenantmig: no database")
	}
	var name sql.NullString
	if err := db.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&name); err != nil {
		return rep, fmt.Errorf("tenantmig: asking for the current database: %w", err)
	}
	if !name.Valid || name.String == "" {
		return rep, errors.New("tenantmig: the connection has no default database")
	}
	rep.Database = name.String
	return rep, nil
}

// finish closes a report and writes its records.
func (p *plan) finish(rep Report) (Report, error) {
	rep.FinishedAt = time.Now().UTC()
	files, err := writeReport(p.opt.ReportDir, rep)
	rep.Files = files
	return rep, err
}

// value is a tenant ID as the column stores it.
func (p *plan) value(c Column, id int64) any {
	if c.String {
		return strconv.FormatInt(id, 10)
	}
	return id
}

// The largest number of distinct values and of row keys listed in a report.
const (
	maxValues = 500
	maxKeys   = 200
)

// inspect reads the state of one column.
func (p *plan) inspect(ctx context.Context, db *sql.DB, i int) (TableReport, error) {
	c := p.cols[i]
	t := TableReport{Table: c.Table, Old: c.Old, New: c.New, String: c.String, Assignments: len(p.assign[i])}
	fail := func(err error) (TableReport, error) {
		return t, fmt.Errorf("tenantmig: table %s: %w", c.Table, err)
	}
	types, err := columnTypes(ctx, db, c.Table)
	if err != nil {
		return t, err
	}
	if len(types) == 0 {
		return t, fmt.Errorf("tenantmig: table %s does not exist in the current database", c.Table)
	}
	if c.Old != "" {
		if _, ok := types[strings.ToLower(c.Old)]; !ok {
			return t, fmt.Errorf("tenantmig: table %s has no column %s", c.Table, c.Old)
		}
	}
	_, hasNew := types[strings.ToLower(c.New)]
	t.NewColumnMissing = !hasNew
	if t.TotalRows, err = count(ctx, db, c, ""); err != nil {
		return t, err
	}
	if t.PrimaryKey, err = primaryKey(ctx, db, c.Table); err != nil {
		return t, err
	}
	table := quote(c.Table)

	// The old values.
	if c.Old != "" {
		pending := "0"
		if hasNew {
			pending = "SUM(CASE WHEN " + unassigned(c) + " THEN 1 ELSE 0 END)"
		}
		rows, err := db.QueryContext(ctx, "SELECT CAST("+quote(c.Old)+" AS BINARY) AS v, COUNT(*) AS n, "+pending+" AS u FROM "+table+
			" GROUP BY v ORDER BY n DESC, v LIMIT "+strconv.Itoa(maxValues+1))
		if err != nil {
			return fail(err)
		}
		for rows.Next() {
			var raw []byte
			var v ValueCount
			var open sql.NullInt64
			if err := rows.Scan(&raw, &v.Rows, &open); err != nil {
				rows.Close()
				return fail(err)
			}
			v.Null, v.Value, v.Unassigned = raw == nil, string(raw), open.Int64
			if !hasNew {
				v.Unassigned = v.Rows
			}
			if id, ok := p.opt.Map[v.Value]; ok && !v.Null {
				v.TenantID = id
			}
			if len(t.Values) == maxValues {
				t.MoreValues = true
				break
			}
			t.Values = append(t.Values, v)
		}
		if err := closeRows(rows); err != nil {
			return fail(err)
		}
	}

	// Rows without a tenant, and those among them that the Map leaves out.
	open := "TRUE"
	if hasNew {
		open = unassigned(c)
		if t.Unassigned, err = count(ctx, db, c, open); err != nil {
			return t, err
		}
	} else {
		t.Unassigned = t.TotalRows
	}
	if c.Old != "" {
		cond, args := p.notMapped(c)
		if t.Unmapped, err = count(ctx, db, c, open+" AND "+cond, args...); err != nil {
			return t, err
		}
	}
	if t.Unassigned > 0 && len(t.PrimaryKey) > 0 {
		// The rows a person has to look at: after a rewrite all that are
		// left, before it those that the Map does not cover.
		cond, args := open, []any(nil)
		if c.Old != "" && t.Unmapped > 0 {
			more, moreArgs := p.notMapped(c)
			cond, args = cond+" AND "+more, moreArgs
		}
		if c.Old == "" || t.Unmapped > 0 {
			keys := make([]string, len(t.PrimaryKey))
			for n, k := range t.PrimaryKey {
				keys[n] = "CAST(" + quote(k) + " AS CHAR)"
			}
			order := make([]string, len(t.PrimaryKey))
			for n, k := range t.PrimaryKey {
				order[n] = quote(k)
			}
			rows, err := db.QueryContext(ctx, "SELECT "+strings.Join(keys, ", ")+" FROM "+table+" WHERE "+cond+
				" ORDER BY "+strings.Join(order, ", ")+" LIMIT "+strconv.Itoa(maxKeys), args...)
			if err != nil {
				return fail(err)
			}
			for rows.Next() {
				vals := make([]sql.NullString, len(t.PrimaryKey))
				dest := make([]any, len(vals))
				for n := range vals {
					dest[n] = &vals[n]
				}
				if err := rows.Scan(dest...); err != nil {
					rows.Close()
					return fail(err)
				}
				key := map[string]string{}
				for n, k := range t.PrimaryKey {
					key[k] = vals[n].String
				}
				t.UnassignedKeys = append(t.UnassignedKeys, key)
			}
			if err := closeRows(rows); err != nil {
				return fail(err)
			}
		}
	}

	// Tenants that this migration does not know.
	if hasNew {
		rows, err := db.QueryContext(ctx, "SELECT CAST("+quote(c.New)+" AS BINARY) AS v, COUNT(*) AS n FROM "+table+" WHERE "+valid(c)+
			" GROUP BY v ORDER BY n DESC, v LIMIT "+strconv.Itoa(maxValues+1))
		if err != nil {
			return fail(err)
		}
		for rows.Next() {
			var raw []byte
			var v ValueCount
			if err := rows.Scan(&raw, &v.Rows); err != nil {
				rows.Close()
				return fail(err)
			}
			v.Value = string(raw)
			if p.known[v.Value] {
				continue
			}
			if _, mapped := p.opt.Map[v.Value]; mapped && c.Old == c.New && p.step == StepInventory {
				continue // an old value that the rewrite is going to replace
			}
			t.Unknown = append(t.Unknown, v)
		}
		if err := closeRows(rows); err != nil {
			return fail(err)
		}
	}
	return t, nil
}

func closeRows(rows *sql.Rows) error {
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	return rows.Close()
}

// count counts the rows of a table that meet a condition.
func count(ctx context.Context, db *sql.DB, c Column, where string, args ...any) (int64, error) {
	q := "SELECT COUNT(*) FROM " + quote(c.Table)
	if where != "" {
		q += " WHERE " + where
	}
	var n int64
	if err := db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("tenantmig: table %s: counting rows: %w", c.Table, err)
	}
	return n, nil
}

func exec(ctx context.Context, db *sql.DB, query string, args ...any) (int64, error) {
	res, err := db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, nil // the driver cannot say; the rewrite itself succeeded
	}
	return n, nil
}

// columnTypes returns the data types of the columns of a table in the
// current database, by lower-case column name. An unknown table has none.
func columnTypes(ctx context.Context, db *sql.DB, table string) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT COLUMN_NAME, DATA_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?", table)
	if err != nil {
		return nil, fmt.Errorf("tenantmig: table %s: reading its columns: %w", table, err)
	}
	types := map[string]string{}
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			rows.Close()
			return nil, fmt.Errorf("tenantmig: table %s: reading its columns: %w", table, err)
		}
		types[strings.ToLower(name)] = strings.ToLower(typ)
	}
	if err := closeRows(rows); err != nil {
		return nil, fmt.Errorf("tenantmig: table %s: reading its columns: %w", table, err)
	}
	return types, nil
}

// primaryKey returns the columns of the primary key in their order; none
// for a table without one.
func primaryKey(ctx context.Context, db *sql.DB, table string) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT COLUMN_NAME FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = 'PRIMARY' ORDER BY SEQ_IN_INDEX", table)
	if err != nil {
		return nil, fmt.Errorf("tenantmig: table %s: reading its primary key: %w", table, err)
	}
	var cols []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, fmt.Errorf("tenantmig: table %s: reading its primary key: %w", table, err)
		}
		if identifier.MatchString(name) {
			cols = append(cols, name)
		}
	}
	if err := closeRows(rows); err != nil {
		return nil, fmt.Errorf("tenantmig: table %s: reading its primary key: %w", table, err)
	}
	return cols, nil
}

// TablesWithColumn returns the base tables of the current database that
// have a column of this name, in alphabetical order: a way to build the
// list of Columns for a database in which every tenant column has the same
// name, and to notice a table that the list forgot.
func TablesWithColumn(ctx context.Context, db *sql.DB, column string) ([]string, error) {
	if !identifier.MatchString(column) {
		return nil, fmt.Errorf("tenantmig: %q is not a column name", column)
	}
	rows, err := db.QueryContext(ctx, `SELECT c.TABLE_NAME FROM information_schema.COLUMNS c
JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
WHERE c.TABLE_SCHEMA = DATABASE() AND c.COLUMN_NAME = ? AND t.TABLE_TYPE = 'BASE TABLE' ORDER BY c.TABLE_NAME`, column)
	if err != nil {
		return nil, fmt.Errorf("tenantmig: listing the tables with a column %s: %w", column, err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, fmt.Errorf("tenantmig: listing the tables with a column %s: %w", column, err)
		}
		tables = append(tables, name)
	}
	if err := closeRows(rows); err != nil {
		return nil, fmt.Errorf("tenantmig: listing the tables with a column %s: %w", column, err)
	}
	return tables, nil
}

// lookup selects the one row of an assignment.
type lookup struct {
	where    string
	args     []any
	tenantID int64
}

var integerTypes = []string{"tinyint", "smallint", "mediumint", "int", "integer", "bigint"}

// newLookup builds the condition for the key of an assignment. A key
// column of an integer type is compared as a number, so that the primary
// key index is used; everything else byte by byte.
func newLookup(c Column, a assign, types map[string]string) (lookup, error) {
	l := lookup{tenantID: a.tenantID}
	var parts []string
	for n, name := range a.key {
		typ, ok := types[strings.ToLower(name)]
		if !ok {
			return l, fmt.Errorf("tenantmig: table %s has no column %s (key of an assignment)", c.Table, name)
		}
		value := a.values[n]
		if slices.Contains(integerTypes, typ) {
			if i, err := strconv.ParseInt(value, 10, 64); err == nil {
				parts, l.args = append(parts, quote(name)+" = ?"), append(l.args, i)
				continue
			}
			if u, err := strconv.ParseUint(value, 10, 64); err == nil {
				parts, l.args = append(parts, quote(name)+" = ?"), append(l.args, u)
				continue
			}
			return l, fmt.Errorf("tenantmig: table %s: %q is not a value of the integer column %s (key of an assignment)", c.Table, value, name)
		}
		parts, l.args = append(parts, same(name)), append(l.args, value)
	}
	l.where = strings.Join(parts, " AND ")
	return l, nil
}

func describeKey(a assign) string {
	parts := make([]string, len(a.key))
	for n, name := range a.key {
		parts[n] = name + "=" + a.values[n]
	}
	return "{" + strings.Join(parts, ", ") + "}"
}
