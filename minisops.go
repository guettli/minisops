// Package minisops encrypts and decrypts SOPS files (YAML) with age.
//
// The files are compatible with the sops CLI (https://github.com/getsops/sops):
// `sops decrypt` reads what minisops writes, and minisops reads what sops
// writes with age keys. The encryption code is copied from getsops/sops (see
// internal/), minisops only leaves out the other key backends (AWS, GCP,
// Azure, Vault, PGP) and their dependencies.
package minisops

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/guettli/minisops/internal/aes"
	sopsage "github.com/guettli/minisops/internal/age"
	"github.com/guettli/minisops/internal/config"
	"github.com/guettli/minisops/internal/core"
	"github.com/guettli/minisops/internal/sops"
	"github.com/guettli/minisops/internal/stores/yaml"
	"github.com/guettli/minisops/internal/version"
)

// EncryptOptions configures EncryptYAML. Recipients is required. At most one
// of the suffix, regex and comment regex rules may be set; without any,
// values whose key ends with "_unencrypted" stay in plaintext, like with
// the sops CLI.
type EncryptOptions struct {
	// Recipients are age recipients ("age1...", "age1pq1..." or "ssh-...").
	// Each of them can decrypt the file.
	Recipients []string

	UnencryptedSuffix       string
	EncryptedSuffix         string
	UnencryptedRegex        string
	EncryptedRegex          string
	UnencryptedCommentRegex string
	EncryptedCommentRegex   string

	// MACOnlyEncrypted computes the MAC only over encrypted values, so
	// plaintext values (for example metadata.labels) can be changed without
	// breaking the file.
	MACOnlyEncrypted bool

	// Indent of the YAML output. 0 means the sops default (4).
	Indent int
}

// EncryptYAML encrypts a plaintext YAML document like `sops encrypt` does.
func EncryptYAML(plaintext []byte, opts EncryptOptions) ([]byte, error) {
	metadata, err := metadataFromOptions(opts)
	if err != nil {
		return nil, err
	}

	store := yaml.NewStore(&config.YAMLStoreConfig{Indent: opts.Indent})

	branches, err := store.LoadPlainFile(plaintext)
	if err != nil {
		return nil, fmt.Errorf("loading plaintext YAML: %w", err)
	}

	if len(branches) < 1 {
		return nil, errors.New("the YAML has no document")
	}

	if store.HasSopsTopLevelKey(branches[0]) {
		return nil, errors.New("the YAML is already encrypted (it has a top-level sops key)")
	}

	tree := sops.Tree{Branches: branches, Metadata: metadata}

	dataKey, err := tree.GenerateDataKey()
	if err != nil {
		return nil, err
	}

	// Like EncryptTree in https://github.com/getsops/sops/blob/v3.13.3/cmd/sops/common/common.go (MPL-2.0).
	cipher := aes.NewCipher()

	mac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		// Not wrapped: the error of the sops code can quote a value.
		return nil, errors.New("encrypting: a value has a type sops cannot encrypt, or an encrypted comment matches UnencryptedCommentRegex")
	}

	tree.Metadata.LastModified = time.Now().UTC()

	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dataKey, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		return nil, fmt.Errorf("encrypting the MAC: %w", err)
	}

	return store.EmitEncryptedFile(tree)
}

// DecryptYAML decrypts a SOPS YAML document and verifies its MAC. Without
// identities, they are loaded like the sops CLI does: SOPS_AGE_KEY,
// SOPS_AGE_KEY_FILE, SOPS_AGE_KEY_CMD, SOPS_AGE_SSH_PRIVATE_KEY_FILE,
// ~/.ssh/id_ed25519 and the default keys.txt in the user config dir.
// Like with the sops CLI, that may run SOPS_AGE_KEY_CMD (once per age key of
// the file) and ask on the terminal for the passphrase of an encrypted key.
// Pass identities to avoid both.
func DecryptYAML(ciphertext []byte, identities ...age.Identity) ([]byte, error) {
	return core.DecryptYAML(ciphertext, func(tree *sops.Tree) {
		if len(identities) == 0 {
			return
		}

		for _, group := range tree.Metadata.KeyGroups {
			for _, key := range group {
				if ageKey, ok := key.(*sopsage.MasterKey); ok {
					sopsage.ParsedIdentities(identities).ApplyToMasterKey(ageKey)
				}
			}
		}
	})
}

// ParseIdentities parses age identities, one per line, like the keys.txt of
// sops: "AGE-SECRET-KEY-1...", "AGE-SECRET-KEY-PQ-1..." and "AGE-PLUGIN-...".
// Empty lines and lines starting with "#" are ignored.
func ParseIdentities(s string) ([]age.Identity, error) {
	var ids sopsage.ParsedIdentities

	err := ids.Import(s)
	if err != nil {
		return nil, err
	}

	return ids, nil
}

func metadataFromOptions(opts EncryptOptions) (sops.Metadata, error) {
	if len(opts.Recipients) == 0 {
		return sops.Metadata{}, errors.New("no age recipients")
	}

	group := make(sops.KeyGroup, 0, len(opts.Recipients))

	for _, r := range opts.Recipients {
		key, err := sopsage.MasterKeyFromRecipient(r)
		if err != nil {
			return sops.Metadata{}, fmt.Errorf("recipient %q: %w", r, err)
		}

		group = append(group, key)
	}

	// Same rule as configFromRule in https://github.com/getsops/sops/blob/v3.13.3/config/config.go.
	rules := 0

	for _, rule := range []string{
		opts.UnencryptedSuffix, opts.EncryptedSuffix, opts.UnencryptedRegex,
		opts.EncryptedRegex, opts.UnencryptedCommentRegex, opts.EncryptedCommentRegex,
	} {
		if rule != "" {
			rules++
		}
	}

	if rules > 1 {
		return sops.Metadata{}, errors.New("cannot use more than one of " + strings.Join([]string{
			"UnencryptedSuffix", "EncryptedSuffix", "UnencryptedRegex",
			"EncryptedRegex", "UnencryptedCommentRegex", "EncryptedCommentRegex",
		}, ", "))
	}

	unencryptedSuffix := opts.UnencryptedSuffix
	if rules == 0 {
		unencryptedSuffix = sops.DefaultUnencryptedSuffix
	}

	return sops.Metadata{
		KeyGroups:               []sops.KeyGroup{group},
		UnencryptedSuffix:       unencryptedSuffix,
		EncryptedSuffix:         opts.EncryptedSuffix,
		UnencryptedRegex:        opts.UnencryptedRegex,
		EncryptedRegex:          opts.EncryptedRegex,
		UnencryptedCommentRegex: opts.UnencryptedCommentRegex,
		EncryptedCommentRegex:   opts.EncryptedCommentRegex,
		MACOnlyEncrypted:        opts.MACOnlyEncrypted,
		Version:                 version.Version,
	}, nil
}
