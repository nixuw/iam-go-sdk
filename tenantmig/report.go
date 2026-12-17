package tenantmig

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Report is the record of one step.
type Report struct {
	// Step is StepInventory, StepRewrite or StepVerify.
	Step string `json:"step"`
	// Database is the database the step ran against.
	Database string `json:"database"`
	// TenantID, Map and Assignments repeat the arguments: the tenant ID,
	// the mapping of old values, and the number of rows assigned by hand.
	TenantID    int64            `json:"tenant_id"`
	Map         map[string]int64 `json:"map,omitempty"`
	Assignments int              `json:"assignments"`
	// StartedAt and FinishedAt frame the step.
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// OK is the verdict of the step. Inventory: every row is covered by
	// the Map or needs no mapping, so a rewrite would leave nothing over
	// (rows assigned by hand are not counted in). Rewrite: nothing else
	// wrote to the tables meanwhile. Verify: all checks passed.
	OK bool `json:"ok"`
	// Problems says what is wrong when OK is false after Rewrite or Verify.
	Problems []string `json:"problems,omitempty"`
	// Tables has one entry per Column, in the order given.
	Tables []TableReport `json:"tables"`
	// Files are the records written for this step.
	Files []string `json:"-"`
}

// TableReport is the part of a Report about one Column.
type TableReport struct {
	// Table, Old, New and String repeat the Column.
	Table  string `json:"table"`
	Old    string `json:"old_column,omitempty"`
	New    string `json:"new_column"`
	String bool   `json:"string_column,omitempty"`
	// NewColumnMissing says that the tenant column does not exist yet. An
	// inventory may run in that state; nothing else may.
	NewColumnMissing bool `json:"new_column_missing,omitempty"`
	// PrimaryKey is the primary key of the table, the key to use in an
	// assignment.
	PrimaryKey []string `json:"primary_key,omitempty"`
	// TotalRows is the number of rows of the table at the end of the step.
	TotalRows int64 `json:"total_rows"`
	// BaselineRows is the number of rows at the first inventory, when
	// HasBaseline is true (Rewrite and Verify).
	BaselineRows int64 `json:"baseline_rows"`
	HasBaseline  bool  `json:"has_baseline"`
	// RowsBefore is the number of rows before a rewrite.
	RowsBefore int64 `json:"rows_before,omitempty"`
	// Values lists the values of the old column with the number of rows of
	// each, most frequent first. MoreValues says that there are more
	// distinct values than a report lists.
	Values     []ValueCount `json:"values,omitempty"`
	MoreValues bool         `json:"more_values,omitempty"`
	// Unassigned is the number of rows without a tenant at the end of the
	// step: NULL, 0, 1, empty, or not a tenant ID at all.
	Unassigned int64 `json:"unassigned_rows"`
	// Unmapped is the number of those rows whose old value the Map does
	// not name: they stay without a tenant unless they are assigned by
	// hand.
	Unmapped int64 `json:"unmapped_rows"`
	// UnassignedKeys are the primary keys of rows without a tenant that
	// need a decision: before the rewrite those the Map does not cover,
	// after it all that are left. The list is cut off at 200 rows.
	UnassignedKeys []map[string]string `json:"unassigned_keys,omitempty"`
	// Assignments is the number of assignments by hand for this column.
	Assignments int `json:"assignments,omitempty"`
	// Assigned, Rewritten and Defaulted say what a rewrite changed: rows
	// assigned by hand, rows per old value of the Map, and rows of a table
	// without old column that got Options.TenantID. A repeated rewrite
	// reports zeros.
	Assigned  int64        `json:"assigned_rows,omitempty"`
	Rewritten []ValueCount `json:"rewritten,omitempty"`
	Defaulted int64        `json:"defaulted_rows,omitempty"`
	// Unknown lists tenant values that look like tenant IDs but are none
	// of this migration's (Options.TenantID, the values of Map, the tenants
	// of Assign), with their number of rows.
	Unknown []ValueCount `json:"unknown_tenants,omitempty"`
}

// ValueCount is one value of a column and the number of rows that have it.
type ValueCount struct {
	// Value is the value as text; Null says that it is SQL NULL.
	Value string `json:"value"`
	Null  bool   `json:"null,omitempty"`
	// Rows is the number of rows with this value; in
	// TableReport.Rewritten the number of rows changed.
	Rows int64 `json:"rows"`
	// Unassigned is how many of them have no tenant yet (inventory).
	Unassigned int64 `json:"unassigned_rows,omitempty"`
	// TenantID is the tenant the Map gives this value; 0 when the Map does
	// not name it.
	TenantID int64 `json:"tenant_id,omitempty"`
}

const baselineFile = "inventory.baseline.json"

// baseline is the number of rows of every table at the first inventory.
type baseline struct {
	Database string           `json:"database"`
	TakenAt  time.Time        `json:"taken_at"`
	Tables   map[string]int64 `json:"tables"`
}

func readBaseline(dir string) (baseline, error) {
	var b baseline
	raw, err := os.ReadFile(filepath.Join(dir, baselineFile))
	if errors.Is(err, os.ErrNotExist) {
		return b, fmt.Errorf("tenantmig: the report directory %s has no inventory; run the inventory step first", dir)
	}
	if err != nil {
		return b, fmt.Errorf("tenantmig: reading the inventory: %w", err)
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, fmt.Errorf("tenantmig: the inventory in %s is damaged: %w", dir, err)
	}
	if b.Tables == nil {
		b.Tables = map[string]int64{}
	}
	return b, nil
}

// mergeBaseline records the number of rows of the tables that the report
// directory has no baseline for yet. What is recorded is never replaced: a
// second inventory, taken after a rewrite, must not become the baseline.
func mergeBaseline(dir string, rep Report) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("tenantmig: creating the report directory: %w", err)
	}
	b := baseline{Database: rep.Database, TakenAt: rep.StartedAt, Tables: map[string]int64{}}
	raw, err := os.ReadFile(filepath.Join(dir, baselineFile))
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &b); err != nil {
			return fmt.Errorf("tenantmig: the inventory in %s is damaged: %w", dir, err)
		}
		if b.Database != "" && b.Database != rep.Database {
			return fmt.Errorf("tenantmig: the report directory %s belongs to the database %s, not %s; use one directory per database", dir, b.Database, rep.Database)
		}
		if b.Tables == nil {
			b.Tables = map[string]int64{}
		}
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("tenantmig: reading the inventory: %w", err)
	}
	changed := false
	for _, t := range rep.Tables {
		if _, ok := b.Tables[t.Table]; !ok {
			b.Tables[t.Table] = t.TotalRows
			changed = true
		}
	}
	if !changed {
		return nil
	}
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, baselineFile), append(out, '\n'))
}

// writeFile writes a record so that a crash leaves either the old file or
// the new one.
func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return fmt.Errorf("tenantmig: writing a record: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("tenantmig: writing a record: %w", err)
	}
	return nil
}

// writeReport writes the two records of a step: <step>-<time>.json and
// <step>-<time>.txt. Earlier records are kept.
func writeReport(dir string, rep Report) ([]string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("tenantmig: creating the report directory: %w", err)
	}
	stamp := rep.FinishedAt.UTC().Format("20060102T150405Z")
	base := filepath.Join(dir, rep.Step+"-"+stamp)
	for n := 2; ; n++ {
		if _, err := os.Stat(base + ".json"); errors.Is(err, os.ErrNotExist) {
			break
		}
		base = filepath.Join(dir, fmt.Sprintf("%s-%s-%d", rep.Step, stamp, n))
	}
	out, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFile(base+".json", append(out, '\n')); err != nil {
		return nil, err
	}
	if err := writeFile(base+".txt", []byte(rep.Text())); err != nil {
		return []string{base + ".json"}, err
	}
	return []string{base + ".json", base + ".txt"}, nil
}

// Text renders the report for people: the text record of the step, which is
// also what Command prints.
func (r Report) Text() string {
	var b strings.Builder
	title := map[string]string{StepInventory: "盘点", StepRewrite: "改写", StepVerify: "核对"}[r.Step]
	fmt.Fprintf(&b, "租户迁移 · %s（%s）\n", title, r.Step)
	fmt.Fprintf(&b, "数据库：%s\n", r.Database)
	fmt.Fprintf(&b, "时间：%s 至 %s（UTC）\n", r.StartedAt.UTC().Format("2006-01-02 15:04:05"), r.FinishedAt.UTC().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "租户 ID：%d\n", r.TenantID)
	if len(r.Map) > 0 {
		keys := make([]string, 0, len(r.Map))
		for k := range r.Map {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = fmt.Sprintf("%q → %d", k, r.Map[k])
		}
		fmt.Fprintf(&b, "旧值对照：%s\n", strings.Join(parts, "，"))
	} else {
		b.WriteString("旧值对照：（没有）\n")
	}
	fmt.Fprintf(&b, "人工指定：%d 行\n", r.Assignments)
	switch {
	case r.Step == StepInventory && r.OK:
		b.WriteString("结论：所有行都有去向（旧值在对照里，或者所在的表没有旧列）。\n")
	case r.Step == StepInventory:
		b.WriteString("结论：有对不上的行或不认识的租户值（见下），改写不会动它们，需要补对照或人工逐条指定。\n")
	case r.Step == StepRewrite && r.OK:
		b.WriteString("结论：改写完成。是否全部归属以核对为准。\n")
	case r.Step == StepRewrite:
		b.WriteString("结论：改写完成，但发现问题（见下）。\n")
	case r.OK:
		b.WriteString("结论：核对通过。\n")
	default:
		b.WriteString("结论：核对不通过，不能进入下一步。\n")
	}
	for _, p := range r.Problems {
		fmt.Fprintf(&b, "  问题：%s\n", p)
	}
	for _, t := range r.Tables {
		b.WriteString("\n")
		switch {
		case t.Old == "":
			fmt.Fprintf(&b, "表 %s：没有旧列，写入 %s", t.Table, t.New)
		case t.Old == t.New:
			fmt.Fprintf(&b, "表 %s：原地改写 %s", t.Table, t.New)
		default:
			fmt.Fprintf(&b, "表 %s：%s → %s", t.Table, t.Old, t.New)
		}
		if t.String {
			b.WriteString("（字符串列）")
		}
		b.WriteString("\n")
		if t.NewColumnMissing {
			fmt.Fprintf(&b, "  租户列 %s 还不存在。\n", t.New)
		}
		fmt.Fprintf(&b, "  总行数：%d", t.TotalRows)
		if t.HasBaseline {
			fmt.Fprintf(&b, "（盘点时 %d）", t.BaselineRows)
		}
		b.WriteString("\n")
		if len(t.Values) > 0 {
			b.WriteString("  旧列取值：\n")
			for _, v := range t.Values {
				value := fmt.Sprintf("%q", v.Value)
				if v.Null {
					value = "NULL"
				}
				target := "不在对照里"
				if v.TenantID != 0 {
					target = fmt.Sprintf("→ %d", v.TenantID)
				}
				fmt.Fprintf(&b, "    %-20s %10d 行（其中未归属 %d 行） %s\n", value, v.Rows, v.Unassigned, target)
			}
			if t.MoreValues {
				fmt.Fprintf(&b, "    （取值超过 %d 种，其余未列出）\n", maxValues)
			}
		}
		if r.Step == StepRewrite {
			fmt.Fprintf(&b, "  本次改写：人工指定 %d 行", t.Assigned)
			for _, v := range t.Rewritten {
				fmt.Fprintf(&b, "，旧值 %q → %d 共 %d 行", v.Value, v.TenantID, v.Rows)
			}
			if t.Old == "" {
				fmt.Fprintf(&b, "，写入租户 %d 共 %d 行", r.TenantID, t.Defaulted)
			}
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "  未归属：%d 行", t.Unassigned)
		if t.Old != "" && r.Step == StepInventory {
			fmt.Fprintf(&b, "，其中旧值不在对照里的 %d 行", t.Unmapped)
		}
		b.WriteString("\n")
		for _, v := range t.Unknown {
			fmt.Fprintf(&b, "  不认识的租户值 %q：%d 行\n", v.Value, v.Rows)
		}
		if len(t.UnassignedKeys) > 0 {
			fmt.Fprintf(&b, "  需要人工指定的行（主键 %s", strings.Join(t.PrimaryKey, ", "))
			if len(t.UnassignedKeys) == maxKeys {
				fmt.Fprintf(&b, "；只列前 %d 行", maxKeys)
			}
			b.WriteString("）：\n")
			for _, key := range t.UnassignedKeys {
				parts := make([]string, len(t.PrimaryKey))
				for i, k := range t.PrimaryKey {
					parts[i] = k + "=" + key[k]
				}
				fmt.Fprintf(&b, "    %s\n", strings.Join(parts, ", "))
			}
		} else if t.Unassigned > 0 && len(t.PrimaryKey) == 0 {
			b.WriteString("  这张表没有主键，未归属的行无法列出。\n")
		}
	}
	return b.String()
}
