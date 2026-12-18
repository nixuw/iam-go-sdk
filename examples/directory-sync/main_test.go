package main

import (
	"context"
	"testing"

	"github.com/nixuw/iam-go-sdk/iamdir"
	"github.com/nixuw/iam-go-sdk/iamtest"
)

// The example mirrors the directory of the local fake IAM.
func TestExample(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	iss.AddServiceClient(iamtest.ServiceClient{ID: "svc_example_mirror", Secrets: []string{"ssk_example_secret"}})
	dir := iss.Directory()
	dir.Grant("svc_example_mirror")
	dir.PutTenant(iamdir.Tenant{ID: 1001, Name: "Example", LoginDomain: "example.test"})
	dir.PutDepartment(iamdir.Department{ID: 1, TenantID: 1001, Name: "Head Office"})
	dir.PutDepartment(iamdir.Department{ID: 3, TenantID: 1001, Name: "Operations", ParentID: 1})
	dir.PutDepartment(iamdir.Department{ID: 12, TenantID: 1001, Name: "Legal", ParentID: 3})
	dir.PutDepartment(iamdir.Department{ID: 5, TenantID: 1001, Name: "Sales", ParentID: 1})
	dir.PutUser(iamtest.DirectoryUser("user-1", 1001, "wx", 12))

	t.Setenv("IAM_ISSUER", iss.URL())
	t.Setenv("IAM_SVC_CLIENT_ID", "svc_example_mirror")
	t.Setenv("IAM_SVC_CLIENT_SECRET", "ssk_example_secret")
	t.Setenv("DIRECTORY_RESOURCE", iamtest.DirectoryResource)
	cfg := loadConfig()
	cfg.caller.HTTPClient = iss.HTTPClient() // trust the fake issuer's certificate

	store := newMemoryStore()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var first iamdir.SyncResult
	err := run(ctx, cfg, store, func(_ context.Context, r iamdir.SyncResult) {
		first = r
		cancel() // one round is enough for the test
	})
	if err != nil {
		t.Fatal(err)
	}
	if !first.Full || first.Tenants != 1 || first.Departments != 4 || first.Users != 1 {
		t.Fatalf("first round: %+v", first)
	}
	// The account is in Legal, so it is in Operations and Head Office as
	// well, and not in Sales.
	for department, want := range map[int64]bool{12: true, 3: true, 1: true, 5: false} {
		if got := store.inDepartment("user-1", department); got != want {
			t.Errorf("in department %d: %v, want %v", department, got, want)
		}
	}
}
