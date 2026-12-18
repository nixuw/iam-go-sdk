package iamgrpc

import (
	"context"
	"net/http"
	"strings"

	"google.golang.org/grpc/metadata"

	iam "github.com/nixuw/iam-go-sdk"
)

// The metadata keys of the operator context: the header names of package
// iam in the lower case that gRPC metadata uses.
var operatorKeys = []string{iam.HeaderActingUser, iam.HeaderActingAccountType, iam.HeaderBusinessTenant, iam.HeaderRunMode}

// WithOperator returns a context whose outgoing calls carry the operator
// context: on whose behalf the call is made, of which account type, in
// which tenant, formal or test (metadata x-acting-user,
// x-acting-account-type, x-business-tenant-id, x-run-mode). Values set
// earlier under these keys are replaced. An operator that is not valid is
// sent as it is and refused by the receiver; check op.Validate first where
// it matters.
func WithOperator(ctx context.Context, op iam.Operator) context.Context {
	h := http.Header{}
	op.SetHeaders(h)
	md, _ := metadata.FromOutgoingContext(ctx)
	md = md.Copy()
	for _, name := range operatorKeys {
		key := strings.ToLower(name)
		md.Delete(key)
		if v := h.Get(name); v != "" {
			md.Set(key, v)
		}
	}
	return metadata.NewOutgoingContext(ctx, md)
}

// Operator reads the operator context from the metadata of an incoming
// call. An incomplete or contradictory context is iam.ErrInvalidOperator.
//
// Only the form is checked. The receiver still has to make sure that the
// caller (Caller) holds the permission to act for users, that the operator
// is a valid account of that tenant in its own directory mirror, that the
// tenant is the one of the resource, and that a test run comes from an
// entry point it trusts.
func Operator(ctx context.Context) (iam.Operator, error) {
	h := http.Header{}
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		for _, name := range operatorKeys {
			for _, v := range md.Get(strings.ToLower(name)) {
				h.Add(name, v)
			}
		}
	}
	return iam.OperatorFromHeaders(h)
}

// BusinessTenant reads the business tenant from the metadata of an incoming
// call (x-business-tenant-id) for calls that touch the data of an
// enterprise without acting for a user. A missing, repeated or malformed
// value is iam.ErrTenantRequired: there is no "all enterprises" between
// services.
func BusinessTenant(ctx context.Context) (int64, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	values := md.Get(strings.ToLower(iam.HeaderBusinessTenant))
	if len(values) != 1 {
		return 0, iam.ErrTenantRequired
	}
	id, err := iam.ParseTenantID(values[0])
	if err != nil {
		return 0, iam.ErrTenantRequired
	}
	return id, nil
}
