package sops

// minisops: replaces the key service based functions of upstream sops.go
// (UpdateMasterKeysWithKeyServices, GetDataKeyWithKeyServices, ...), which
// pull in gRPC. The logic is the same, but the master keys are called
// directly, like upstream's local key service does.
// Derived from https://github.com/getsops/sops/blob/v3.13.3/sops.go (MPL-2.0).

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/guettli/minisops/internal/shamir"
)

// GenerateDataKey creates a random data key and encrypts it with all master keys.
func (tree *Tree) GenerateDataKey() ([]byte, error) {
	dataKey := make([]byte, 32)

	_, err := rand.Read(dataKey)
	if err != nil {
		return nil, fmt.Errorf("could not generate random key: %w", err)
	}

	err = tree.Metadata.UpdateMasterKeys(dataKey)
	if err != nil {
		return nil, err
	}

	return dataKey, nil
}

// UpdateMasterKeys encrypts the data key with every master key. With more
// than one key group, the data key is split with Shamir's secret sharing.
func (m *Metadata) UpdateMasterKeys(dataKey []byte) error {
	if len(m.KeyGroups) == 0 {
		return errors.New("no key groups provided")
	}

	parts := [][]byte{dataKey}

	if len(m.KeyGroups) > 1 {
		if m.ShamirThreshold == 0 {
			m.ShamirThreshold = len(m.KeyGroups)
		}

		var err error

		parts, err = shamir.Split(dataKey, len(m.KeyGroups), m.ShamirThreshold)
		if err != nil {
			return fmt.Errorf("could not split data key into parts for Shamir: %w", err)
		}
	}

	for i, group := range m.KeyGroups {
		if len(group) == 0 {
			return errors.New("empty key group provided")
		}

		for _, key := range group {
			err := key.Encrypt(parts[i])
			if err != nil {
				return fmt.Errorf("failed to encrypt data key with master key %q: %w", key.ToString(), err)
			}
		}
	}

	m.DataKey = dataKey

	return nil
}

// GetDataKey decrypts the data key with the first master key per group that
// works, and combines the Shamir parts if there is more than one group.
func (m *Metadata) GetDataKey() ([]byte, error) {
	if m.DataKey != nil {
		return m.DataKey, nil
	}

	if len(m.KeyGroups) == 0 {
		return nil, errors.New("the file has no age keys")
	}

	var (
		parts [][]byte
		errs  []error
	)

	for i, group := range m.KeyGroups {
		part, err := decryptGroup(group)
		if err != nil {
			errs = append(errs, fmt.Errorf("key group %d: %w", i, err))

			continue
		}

		parts = append(parts, part)
	}

	var dataKey []byte

	switch {
	case len(m.KeyGroups) == 1 && len(parts) == 1:
		dataKey = parts[0]
	case len(m.KeyGroups) > 1 && len(parts) >= m.ShamirThreshold:
		var err error

		dataKey, err = shamir.Combine(parts)
		if err != nil {
			return nil, fmt.Errorf("could not get data key from Shamir parts: %w", err)
		}
	default:
		return nil, fmt.Errorf("could not decrypt the data key: %w", errors.Join(errs...))
	}

	m.DataKey = dataKey

	return dataKey, nil
}

func decryptGroup(group KeyGroup) ([]byte, error) {
	if len(group) == 0 {
		return nil, errors.New("no age key in this group")
	}

	errs := make([]error, 0, len(group))

	for _, key := range group {
		part, err := key.Decrypt()
		if err == nil {
			return part, nil
		}

		errs = append(errs, fmt.Errorf("%s: %w", key.ToString(), err))
	}

	return nil, errors.Join(errs...)
}
