// Package tenantmig moves the existing rows of a MySQL database into
// tenants: it gives every row of the tables that belong to an enterprise the
// tenant ID that IAM assigned. Every system uses it for its own database, so
// that the rules are the same everywhere:
//
//   - Nothing has a default. The tenant ID is a required argument; without
//     it nothing is executed, not even a query.
//   - Only rows whose old value was named explicitly are rewritten. Rows
//     whose old value is 0, empty or anything else are never attached to a
//     tenant automatically: they are listed, and a person assigns them one
//     by one.
//   - The work is three steps, each leaving a record (JSON and text) in the
//     report directory: Inventory, Rewrite, Verify. Verify fails unless
//     every row has a tenant, every tenant is a known one, and no table
//     gained or lost a row since the inventory.
//   - Every step can be repeated. A Rewrite that failed half-way is run
//     again and ends in the same state.
//
// A system describes its tenant columns once and wraps Command as its
// "tenant-migrate" subcommand:
//
//	cmd := tenantmig.Command{
//		Name: "example-service tenant-migrate",
//		Columns: []tenantmig.Column{
//			{Table: "orders", Old: "company_id", New: "tenant_id"},      // old column → new column
//			{Table: "sessions", Old: "tenant_id", New: "tenant_id", String: true}, // rewritten in place
//			{Table: "devices", New: "tenant_id"},                        // no old column: new ownership
//		},
//		Open: func(ctx context.Context) (*sql.DB, error) { return sql.Open("mysql", dsn) },
//	}
//	err := cmd.Run(ctx, os.Args[2:])
//
// and an operator runs, inside the maintenance window and after a backup:
//
//	example-service tenant-migrate -step inventory -tenant-id 1001 -map 1=1001 -report-dir ./migration
//	example-service tenant-migrate -step rewrite   -tenant-id 1001 -map 1=1001 -assign rows.json -report-dir ./migration
//	example-service tenant-migrate -step verify    -tenant-id 1001 -map 1=1001 -assign rows.json -report-dir ./migration
//
// The package changes data only. The schema steps around it belong to the
// migration mechanism of each system: add the tenant column as nullable and
// without default before the inventory, make it NOT NULL with a "not 0"
// constraint after Verify passed, drop the old column one release later.
//
// The package depends on database/sql only; the caller brings the MySQL
// driver.
package tenantmig
