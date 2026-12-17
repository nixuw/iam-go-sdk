package tenantmig

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Command is the "tenant-migrate" subcommand of a system: the same flags
// and the same behaviour everywhere.
//
//	<name> -step inventory|rewrite|verify -tenant-id <ID> [-map <old>=<new>]... [-assign <file>] -report-dir <dir>
//
// The flags are checked before the database is opened: without a tenant ID
// the command fails without connecting to anything.
type Command struct {
	// Name is how the command is called, for the usage text: for example
	// "example-service tenant-migrate".
	Name string
	// Columns are the tenant columns of the system's database. Either
	// Columns or ColumnsFunc is required.
	Columns []Column
	// ColumnsFunc returns the tenant columns when they are found by looking
	// at the database (see TablesWithColumn). It is called after Open.
	ColumnsFunc func(ctx context.Context, db *sql.DB) ([]Column, error)
	// Open opens the database of the system. Required. Run closes it.
	Open func(ctx context.Context) (*sql.DB, error)
	// Stdout receives the text record of the step and Stderr the usage
	// text; the defaults are os.Stdout and os.Stderr.
	Stdout io.Writer
	Stderr io.Writer
}

// mapFlag collects repeated -map old=new flags.
type mapFlag map[string]int64

func (m mapFlag) String() string { return "" }

func (m mapFlag) Set(v string) error {
	at := strings.LastIndex(v, "=")
	if at < 0 {
		return errors.New("want <old value>=<tenant ID>")
	}
	id, err := strconv.ParseInt(v[at+1:], 10, 64)
	if err != nil {
		return errors.New("want <old value>=<tenant ID>")
	}
	if _, dup := m[v[:at]]; dup {
		return fmt.Errorf("the old value %q is mapped twice", v[:at])
	}
	m[v[:at]] = id
	return nil
}

// Run parses the arguments (without the program and subcommand names), runs
// the step and prints its text record. The error is the one of the step: in
// particular ErrTenantIDRequired when no tenant ID was given, and
// ErrVerifyFailed when the verification did not pass. The caller prints it
// and exits with a status other than 0.
func (c Command) Run(ctx context.Context, args []string) error {
	stdout, stderr := c.Stdout, c.Stderr
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	name := c.Name
	if name == "" {
		name = "tenant-migrate"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	step := fs.String("step", "", "inventory, rewrite or verify")
	tenantID := fs.Int64("tenant-id", 0, "the tenant ID that IAM assigned (required, greater than 1)")
	mapping := mapFlag{}
	fs.Var(mapping, "map", "`old=new`: rows whose old value is exactly old get the tenant ID new; may be repeated")
	assignFile := fs.String("assign", "", "JSON `file` with the rows assigned by hand: [{\"table\":…,\"column\":…,\"key\":{…},\"tenant_id\":…}]")
	reportDir := fs.String("report-dir", "", "`directory` for the records of the three steps (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("tenantmig: unexpected argument %q", fs.Arg(0))
	}
	// Everything that can be wrong without the database is found here.
	if *tenantID <= 1 {
		return ErrTenantIDRequired
	}
	if *step != StepInventory && *step != StepRewrite && *step != StepVerify {
		return fmt.Errorf("tenantmig: -step must be %s, %s or %s", StepInventory, StepRewrite, StepVerify)
	}
	if c.Open == nil || (c.Columns == nil) == (c.ColumnsFunc == nil) {
		return errors.New("tenantmig: the command needs Open and either Columns or ColumnsFunc")
	}
	opt := Options{TenantID: *tenantID, Map: mapping, ReportDir: *reportDir}
	if *assignFile != "" {
		raw, err := os.ReadFile(*assignFile)
		if err != nil {
			return fmt.Errorf("tenantmig: reading the assignments: %w", err)
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&opt.Assign); err != nil {
			return fmt.Errorf("tenantmig: the assignments in %s are not the expected JSON: %w", *assignFile, err)
		}
	}
	cols := c.Columns
	if cols != nil {
		if _, err := validate(cols, opt); err != nil {
			return err
		}
	} else if _, err := validate([]Column{{Table: "t", New: "c"}}, Options{TenantID: opt.TenantID, Map: opt.Map, ReportDir: opt.ReportDir}); err != nil {
		return err
	}

	db, err := c.Open(ctx)
	if err != nil {
		return fmt.Errorf("tenantmig: opening the database: %w", err)
	}
	defer db.Close()
	if cols == nil {
		if cols, err = c.ColumnsFunc(ctx, db); err != nil {
			return err
		}
	}
	var rep Report
	switch *step {
	case StepInventory:
		rep, err = Inventory(ctx, db, cols, opt)
	case StepRewrite:
		rep, err = Rewrite(ctx, db, cols, opt)
	default:
		rep, err = Verify(ctx, db, cols, opt)
	}
	if rep.Database != "" {
		fmt.Fprint(stdout, rep.Text())
		for _, f := range rep.Files {
			fmt.Fprintf(stdout, "\n记录：%s", f)
		}
		fmt.Fprintln(stdout)
	}
	return err
}
