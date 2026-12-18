module github.com/nixuw/iam-go-sdk/tenantmig/mysqltest

go 1.26.11

require (
	github.com/go-sql-driver/mysql v1.8.1
	github.com/nixuw/iam-go-sdk v0.0.0
)

require filippo.io/edwards25519 v1.1.0 // indirect

replace github.com/nixuw/iam-go-sdk => ../..
