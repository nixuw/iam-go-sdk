package iamgrpc_test

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/metadata"

	iam "github.com/nixuw/iam-go-sdk"
	"github.com/nixuw/iam-go-sdk/iamgrpc"
)

// received turns what a client context sends into what a server sees.
func received(ctx context.Context) context.Context {
	md, _ := metadata.FromOutgoingContext(ctx)
	return metadata.NewIncomingContext(context.Background(), md.Copy())
}

func TestOperatorMetadata(t *testing.T) {
	employee := iam.Operator{Subject: "user-1", AccountType: iam.AccountTenant, TenantID: 1001}
	out := iamgrpc.WithOperator(context.Background(), employee)
	md, _ := metadata.FromOutgoingContext(out)
	if md.Get("x-acting-user")[0] != "user-1" || md.Get("x-acting-account-type")[0] != "TENANT" || md.Get("x-business-tenant-id")[0] != "1001" || md.Get("x-run-mode")[0] != "formal" {
		t.Fatalf("outgoing metadata: %v", md)
	}
	got, err := iamgrpc.Operator(received(out))
	if err != nil || got != (iam.Operator{Subject: "user-1", AccountType: iam.AccountTenant, TenantID: 1001, Mode: iam.RunModeFormal}) {
		t.Fatalf("operator: %+v, %v", got, err)
	}
	if id, err := iamgrpc.BusinessTenant(received(out)); err != nil || id != 1001 {
		t.Fatalf("business tenant: %d, %v", id, err)
	}

	// Setting it again replaces the first operator and keeps other metadata.
	base := metadata.AppendToOutgoingContext(out, "x-request-id", "r-1")
	tester := iam.Operator{Subject: "root-1", AccountType: iam.AccountPlatform, TenantID: 1002, Mode: iam.RunModeTest}
	again := iamgrpc.WithOperator(base, tester)
	md, _ = metadata.FromOutgoingContext(again)
	if len(md.Get("x-acting-user")) != 1 || md.Get("x-request-id")[0] != "r-1" {
		t.Fatalf("metadata after the second operator: %v", md)
	}
	if got, err := iamgrpc.Operator(received(again)); err != nil || got != tester {
		t.Fatalf("second operator: %+v, %v", got, err)
	}
	// The first context is unchanged.
	if got, _ := iamgrpc.Operator(received(out)); got.Subject != "user-1" {
		t.Fatalf("WithOperator changed the context it was given: %+v", got)
	}

	// What a receiver refuses.
	for name, ctx := range map[string]context.Context{
		"no metadata":      context.Background(),
		"no operator":      metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-request-id", "r-1")),
		"no tenant":        received(iamgrpc.WithOperator(context.Background(), iam.Operator{Subject: "user-1", AccountType: iam.AccountTenant})),
		"platform, formal": received(iamgrpc.WithOperator(context.Background(), iam.Operator{Subject: "root-1", AccountType: iam.AccountPlatform, TenantID: 1001})),
		"two acting users": metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"x-acting-user", "user-1", "x-acting-user", "user-2", "x-acting-account-type", "TENANT", "x-business-tenant-id", "1001")),
		"two tenants": metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"x-acting-user", "user-1", "x-acting-account-type", "TENANT", "x-business-tenant-id", "1001", "x-business-tenant-id", "1002")),
	} {
		if got, err := iamgrpc.Operator(ctx); !errors.Is(err, iam.ErrInvalidOperator) || got != (iam.Operator{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, md := range map[string]metadata.MD{
		"missing":      nil,
		"tenant 0":     metadata.Pairs("x-business-tenant-id", "0"),
		"tenant 1":     metadata.Pairs("x-business-tenant-id", "1"),
		"not a number": metadata.Pairs("x-business-tenant-id", "all"),
		"padded":       metadata.Pairs("x-business-tenant-id", " 1001"),
		"twice":        metadata.Pairs("x-business-tenant-id", "1001", "x-business-tenant-id", "1001"),
	} {
		if id, err := iamgrpc.BusinessTenant(metadata.NewIncomingContext(context.Background(), md)); !errors.Is(err, iam.ErrTenantRequired) || id != 0 {
			t.Errorf("business tenant %s: %d, %v", name, id, err)
		}
	}
}
