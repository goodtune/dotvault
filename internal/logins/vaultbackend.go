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
	client VaultClient
	mount  string
	root   string // "users/gary/logins/", always ends in "/"
}

// NewVaultBackend binds a Backend to one folder of one user's key space.
//
// The username and prefix are validated by vaultfs.NewStore — the binding the
// mount, the Docker volumes and `dotvault kv` use — so there is one definition
// of what a safe user root is. The store itself is not used beyond that: a
// login needs the custom metadata that comes back with a data read, and the
// metadata endpoints, neither of which the store has. Every operation here
// instead addresses the secret through the one path method below, so a read,
// the check-and-set write that follows it, and the metadata calls cannot
// name different secrets.
func NewVaultBackend(c VaultClient, kvMount, userPrefix, username, folder string) (Backend, error) {
	if _, err := vaultfs.NewStore(c, kvMount, userPrefix, username); err != nil {
		return nil, err
	}
	clean, err := kvpath.CleanEditableRoot(folder)
	if err != nil {
		return nil, fmt.Errorf("logins: folder %q: %w", folder, err)
	}
	return &vaultBackend{
		client: c,
		mount:  kvMount,
		root:   vaultfs.UserRoot(userPrefix, username) + clean + "/",
	}, nil
}

// path is the Vault path of the login called name. Service.validName has
// already established that name is a single segment; it is checked again here
// because this is the last point before the path leaves the process.
func (b *vaultBackend) path(name string) (string, error) {
	if err := kvpath.ValidateName(name); err != nil || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("%w: not a login name", ErrInvalid)
	}
	return b.root + name, nil
}

func (b *vaultBackend) List(ctx context.Context) ([]string, error) {
	entries, err := b.client.ListKVv2(ctx, b.mount, b.root)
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
	p, err := b.path(name)
	if err != nil {
		return nil, err
	}
	secret, err := b.client.ReadKVv2(ctx, b.mount, p)
	// A soft-deleted secret reads back with its version metadata and no
	// data; for a login that is the same as not being there.
	if err != nil || secret == nil || secret.Data == nil {
		return nil, err
	}
	return &Entry{Data: secret.Data, Version: secret.Version, Meta: secret.CustomMetadata}, nil
}

func (b *vaultBackend) WriteCAS(ctx context.Context, name string, data map[string]any, cas int) error {
	p, err := b.path(name)
	if err != nil {
		return err
	}
	err = b.client.WriteKVv2CAS(ctx, b.mount, p, data, cas)
	if errors.Is(err, vault.ErrCASMismatch) {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return err
}

func (b *vaultBackend) Meta(ctx context.Context, name string) (map[string]string, bool, error) {
	p, err := b.path(name)
	if err != nil {
		return nil, false, err
	}
	return b.client.ReadKVv2CustomMetadata(ctx, b.mount, p)
}

func (b *vaultBackend) SetMeta(ctx context.Context, name string, meta map[string]string) error {
	p, err := b.path(name)
	if err != nil {
		return err
	}
	return b.client.PatchKVv2CustomMetadata(ctx, b.mount, p, meta)
}
