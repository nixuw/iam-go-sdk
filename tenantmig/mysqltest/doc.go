// Package mysqltest holds the tests of package tenantmig that need a real
// MySQL server. It is a module of its own so that the MySQL driver, which
// only these tests use, is no dependency of the SDK.
//
// The tests read the data source name from TENANTMIG_MYSQL_DSN and are
// skipped without it; scripts/mysql-test.sh starts a private server, runs
// them and stops the server again.
package mysqltest
