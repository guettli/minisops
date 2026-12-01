// Package core decrypts SOPS YAML. It is separate from package minisops so
// that the compat tests can inject a data key (upstream's PGP test files).
package core

import (
	"errors"
	"fmt"
	"time"

	"github.com/guettli/minisops/internal/aes"
	"github.com/guettli/minisops/internal/config"
	"github.com/guettli/minisops/internal/sops"
	"github.com/guettli/minisops/internal/stores/yaml"
)

// DecryptYAML decrypts and verifies the MAC, like DataWithFormat in
// https://github.com/getsops/sops/blob/v3.13.3/decrypt/decrypt.go (MPL-2.0). prepare is called after loading, before the
// data key is decrypted.
func DecryptYAML(ciphertext []byte, prepare func(*sops.Tree)) ([]byte, error) {
	store := yaml.NewStore(&config.YAMLStoreConfig{})

	tree, err := store.LoadEncryptedFile(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("loading SOPS YAML: %w", err)
	}

	prepare(&tree)

	dataKey, err := tree.Metadata.GetDataKey()
	if err != nil {
		return nil, err
	}

	cipher := aes.NewCipher()

	mac, err := tree.Decrypt(dataKey, cipher)
	if err != nil {
		return nil, fmt.Errorf("decrypting: %w", err)
	}

	fileMAC, err := cipher.Decrypt(tree.Metadata.MessageAuthenticationCode, dataKey, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		return nil, fmt.Errorf("decrypting the MAC: %w", err)
	}

	if fileMAC != mac {
		return nil, errors.New("MAC mismatch: the file was modified")
	}

	return store.EmitPlainFile(tree.Branches)
}
