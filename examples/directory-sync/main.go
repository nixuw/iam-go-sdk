// Command directory-sync shows a system keeping its own read-only copy of
// the enterprise directory of IAM: tenants, departments and accounts.
//
//	IAM_ISSUER=https://iam.example.com \
//	IAM_SVC_CLIENT_ID=<client id of the service credential> IAM_SVC_CLIENT_SECRET=... \
//	DIRECTORY_RESOURCE=urn:iam:app:directory \
//	go run ./examples/directory-sync
//
// The service credential needs a system grant on the directory service with
// directory.tenants.read, directory.departments.read and
// directory.users.read. The example keeps the mirror in memory (store.go); a
// real system implements iamdir.Store on its own tables.
package main

import (
	"context"
	"log"
	"log/slog"
	"os"
	"os/signal"

	iam "github.com/nixuw/iam-go-sdk"
	"github.com/nixuw/iam-go-sdk/iamdir"
)

type config struct {
	caller   iam.CallerConfig
	resource string // resource identifier of the directory service
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	store := newMemoryStore()
	if err := run(ctx, loadConfig(), store, func(_ context.Context, r iamdir.SyncResult) {
		log.Printf("directory synchronised: %d tenants, %d departments, %d accounts in the mirror", len(store.tenants), len(store.departments), len(store.users))
	}); err != nil {
		log.Fatal(err)
	}
}

func loadConfig() config {
	// For a local integration environment over plain http only.
	insecure := os.Getenv("IAM_ALLOW_INSECURE") == "true"
	return config{
		resource: os.Getenv("DIRECTORY_RESOURCE"),
		caller: iam.CallerConfig{
			Issuer:                 os.Getenv("IAM_ISSUER"),
			ClientID:               os.Getenv("IAM_SVC_CLIENT_ID"),
			Credential:             iam.ClientSecret(os.Getenv("IAM_SVC_CLIENT_SECRET")),
			AllowInsecureIssuer:    insecure,
			AllowInsecureTransport: insecure,
		},
	}
}

func run(ctx context.Context, cfg config, store iamdir.Store, onSynced func(context.Context, iamdir.SyncResult)) error {
	// iam:start
	caller, err := iam.NewCaller(ctx, cfg.caller)
	if err != nil {
		return err
	}
	client, err := iamdir.NewClient(iamdir.ClientConfig{
		Caller:     caller,
		BaseURL:    cfg.caller.Issuer, // the Directory API lives at the address of IAM
		Resource:   cfg.resource,
		HTTPClient: cfg.caller.HTTPClient,
	})
	if err != nil {
		return err
	}
	// A full reconciliation first, then the changes every minute, and a
	// full reconciliation again once a day. Run returns when ctx ends.
	syncer := iamdir.NewSyncer(client, store, iamdir.SyncOptions{Logger: slog.Default(), OnSynced: onSynced})
	return syncer.Run(ctx)
	// iam:end
}
