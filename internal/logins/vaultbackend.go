package logins

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/goodtune/dotvault/internal/kvpath"
	"github.com/goodtune/dotvault/internal/vault"
	"github.com/goodtune/dotvault/internal/vaultfs"
)

// VaultClient is the subset of *vault.Client the backend needs: the data
// operations the filesystem store already narrows to, a check-and-set write,
// and the two metadata calls.
type VaultClient interface {
	vaultfs.KVClient
	WriteKVv2CAS(ctx context.Context, mount, path string, data map[string]any, cas int) error
	ReadKVv2CustomMetadata(ctx context.Context, mount, path string) (map[string]string, bool, error)
	PatchKVv2CustomMetadata(ctx context.Context, mount, path string, meta map[string]string) error
}

type vaultBackend struct {
	store  vaultfs.Store
	cas    vaultfs.CASWriter
	client VaultClient
	mount  string
	folder string // "logins"
	root   string // "users/gary/logins/"
}

// NewVaultBackend binds a Backend to one folder of one user's key space.
//
// The data side goes through vaultfs.NewStore — the same binding the mount,
// the Docker volumes and `dotvault kv` use — so the username and prefix are
// validated by the one definition. Metadata lives on a different Vault path
// the store has no operation for, so that path is composed here from the
// same vaultfs.UserRoot.
func NewVaultBackend(c VaultClient, kvMount, userPrefix, username, folder string) (Backend, error) {
	store, err := vaultfs.NewStore(c, kvMount, userPrefix, username)
	if err != nil {
		return nil, err
	}
	cas, ok := store.(vaultfs.CASWriter)
	if !ok {
		return nil, fmt.Errorf("logins: store does not support check-and-set writes")
	}
	clean, err := kvpath.CleanEditableRoot(folder)
	if err != nil {
		return nil, fmt.Errorf("logins: folder %q: %w", folder, err)
	}
	return &vaultBackend{
		store:  store,
		cas:    cas,
		client: c,
		mount:  kvMount,
		folder: clean,
		root:   vaultfs.UserRoot(userPrefix, username) + clean + "/",
	}, nil
}

func (b *vaultBackend) rel(name string) string { return b.folder + "/" + name }

func (b *vaultBackend) List(ctx context.Context) ([]string, error) {
	entries, err := b.store.List(ctx, b.folder)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if strings.HasSuffix(e, "/") {
			continue // a sub-folder, not a login
		}
		names = append(names, e)
	}
	return names, nil
}

func (b *vaultBackend) Read(ctx context.Context, name string) (*Entry, error) {
	// Straight through the client rather than the store: the store's Secret
	// has no place for the custom metadata that comes back with the data,
	// and reading both from one response is the point.
	secret, err := b.client.ReadKVv2(ctx, b.mount, b.root+name)
	// A soft-deleted secret reads back with its version metadata and no
	// data; for a login that is the same as not being there.
	if err != nil || secret == nil || secret.Data == nil {
		return nil, err
	}
	return &Entry{Data: secret.Data, Version: secret.Version, Meta: secret.CustomMetadata}, nil
}

func (b *vaultBackend) WriteCAS(ctx context.Context, name string, data map[string]any, cas int) error {
	err := b.cas.WriteCAS(ctx, b.rel(name), data, cas)
	if errors.Is(err, vault.ErrCASMismatch) {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return err
}

func (b *vaultBackend) Meta(ctx context.Context, name string) (map[string]string, bool, error) {
	return b.client.ReadKVv2CustomMetadata(ctx, b.mount, b.root+name)
}

func (b *vaultBackend) SetMeta(ctx context.Context, name string, meta map[string]string) error {
	return b.client.PatchKVv2CustomMetadata(ctx, b.mount, b.root+name, meta)
}
