// Package iamdir gives a business system its copy of the enterprise
// directory that IAM keeps: tenants, departments and accounts.
//
// It has three parts:
//
//   - Client reads the Directory API of IAM (/api/directory/v1) with system
//     tokens obtained through an iam.Caller.
//   - Syncer keeps a read-only mirror up to date: an incremental pull every
//     one to five minutes, a full reconciliation once a day, and a single
//     lookup (EnsureUser) for an account that signs in or is acted for
//     before the mirror has it. The system implements Store on its own
//     tables.
//   - The department tree functions (DeptPath, PathIDs, InSubtree,
//     SubtreeLike, AncestorsOf) are the one algorithm with which every
//     system decides "this department and everything below it".
//
// A mirror is set up like this:
//
//	client, err := iamdir.NewClient(iamdir.ClientConfig{
//		Caller:   caller,                  // *iam.Caller of this system
//		BaseURL:  issuer,                  // the address of IAM
//		Resource: "urn:iam:app:directory", // as shown in the IAM console
//	})
//	syncer := iamdir.NewSyncer(client, store, iamdir.SyncOptions{Logger: logger})
//	go syncer.Run(ctx)
//
// # Department tree
//
// A department carries the chain of IDs from the root of its tenant down to
// itself as its path, e.g. "/1/3/12/". A person is in department D or below
// exactly when the ID of D is in AncestorsOf(the paths of the person's
// departments). Grants, role members, task assignment and device ownership
// all use this one rule.
//
// # What the mirror decides
//
// Whether an account is valid right now, and whether it is an administrator
// of its tenant, is read from the mirror, not only from the claims of the
// token the account signed in with: once IAM dismisses an administrator or
// disables an account, the next round brings the change. Platform accounts
// are not in the directory at all.
package iamdir
