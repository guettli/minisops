// Package compat tests minisops against the getsops/sops library and its
// test files. The sops version comes from this go.mod (Dependabot bumps it),
// so every new sops release is checked.
package compat

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	upsops "github.com/getsops/sops/v3"
	upaes "github.com/getsops/sops/v3/aes"
	upage "github.com/getsops/sops/v3/age"
	upconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/decrypt"
	uppgp "github.com/getsops/sops/v3/pgp"
	upshamir "github.com/getsops/sops/v3/shamir"
	upyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/guettli/minisops"
	"github.com/guettli/minisops/internal/core"
	"github.com/guettli/minisops/internal/sops"
)

const keysFile = "../testdata/upstream-test-keys.txt"

var recipients = []string{
	"age1lzd99uklcjnc0e7d860axevet2cz99ce9pq6tzuzd05l5nr28ams36nvun",
}

// upstreamDir is the getsops/sops module in the module cache.
func upstreamDir(t *testing.T) string {
	t.Helper()

	out, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/getsops/sops/v3").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}

	return strings.TrimSpace(string(out))
}

func setKeyFileEnv(t *testing.T) {
	t.Helper()

	abs, err := filepath.Abs(keysFile)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("SOPS_AGE_KEY_FILE", abs)
}

func plaintexts(t *testing.T) map[string][]byte {
	t.Helper()

	files, err := filepath.Glob("../testdata/golden/age/*.default.plain.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no golden files: %v", err)
	}

	m := map[string][]byte{}

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}

		m[filepath.Base(f)] = b
	}

	return m
}

func options() map[string]minisops.EncryptOptions {
	regex := "^(data|stringData|hello|example_.*|.*key.*)$"

	return map[string]minisops.EncryptOptions{
		"default": {Recipients: recipients},
		"regex":   {Recipients: recipients, EncryptedRegex: regex},
		"maconly": {Recipients: recipients, EncryptedRegex: regex, MACOnlyEncrypted: true},
	}
}

// TestUpstreamDecryptsMinisops: the sops library decrypts what minisops
// encrypts.
func TestUpstreamDecryptsMinisops(t *testing.T) {
	setKeyFileEnv(t)

	for name, plain := range plaintexts(t) {
		for mode, opts := range options() {
			enc, err := minisops.EncryptYAML(plain, opts)
			if err != nil {
				t.Fatalf("%s/%s: %v", name, mode, err)
			}

			got, err := decrypt.Data(enc, "yaml")
			if err != nil {
				t.Fatalf("%s/%s: upstream decrypt: %v\n%s", name, mode, err, enc)
			}

			if !bytes.Equal(got, plain) {
				t.Errorf("%s/%s: got:\n%s\nwant:\n%s", name, mode, got, plain)
			}
		}
	}
}

// TestMinisopsDecryptsUpstream: minisops decrypts what the sops library
// encrypts (like EncryptTree in upstream cmd/sops/common).
func TestMinisopsDecryptsUpstream(t *testing.T) {
	setKeyFileEnv(t)

	for name, plain := range plaintexts(t) {
		for mode, opts := range options() {
			enc, err := upstreamEncrypt(plain, opts)
			if err != nil {
				t.Fatalf("%s/%s: upstream encrypt: %v", name, mode, err)
			}

			got, err := minisops.DecryptYAML(enc)
			if err != nil {
				t.Fatalf("%s/%s: %v\n%s", name, mode, err, enc)
			}

			if !bytes.Equal(got, plain) {
				t.Errorf("%s/%s: got:\n%s\nwant:\n%s", name, mode, got, plain)
			}
		}
	}
}

func upstreamEncrypt(plain []byte, opts minisops.EncryptOptions) ([]byte, error) {
	store := upyaml.NewStore(&upconfig.YAMLStoreConfig{})

	branches, err := store.LoadPlainFile(plain)
	if err != nil {
		return nil, err
	}

	keys, err := upage.MasterKeysFromRecipients(strings.Join(opts.Recipients, ","))
	if err != nil {
		return nil, err
	}

	group := make(upsops.KeyGroup, 0, len(keys))
	for _, k := range keys {
		group = append(group, k)
	}

	unencryptedSuffix := ""
	if opts.EncryptedRegex == "" {
		unencryptedSuffix = upsops.DefaultUnencryptedSuffix
	}

	tree := upsops.Tree{
		Branches: branches,
		Metadata: upsops.Metadata{
			KeyGroups:         []upsops.KeyGroup{group},
			UnencryptedSuffix: unencryptedSuffix,
			EncryptedRegex:    opts.EncryptedRegex,
			MACOnlyEncrypted:  opts.MACOnlyEncrypted,
			Version:           "3",
		},
	}

	dataKey, errs := tree.GenerateDataKey()
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	cipher := upaes.NewCipher()

	mac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		return nil, err
	}

	tree.Metadata.LastModified = time.Now().UTC()

	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dataKey, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		return nil, err
	}

	return store.EmitEncryptedFile(tree)
}

// TestUpstreamPGPGoldenFiles decrypts the encrypted test files of
// getsops/sops with minisops. They use PGP keys, which minisops does not
// support, so the data key is unwrapped here with upstream's PGP test key
// and injected. Values, comments and the MAC are then handled by minisops,
// and the result must equal `sops decrypt` (testdata/golden/upstream).
func TestUpstreamPGPGoldenFiles(t *testing.T) {
	up := upstreamDir(t)

	keyring := pgpKeyring(t, filepath.Join(up, "pgp/sops_functional_tests_key.asc"))

	files := map[string]string{
		"example":                       "example.yaml",
		"comments":                      "functional-tests/res/comments.enc.yaml",
		"comments_unencrypted_comments": "functional-tests/res/comments_unencrypted_comments.yaml",
		"format":                        "functional-tests/res/format.enc.yaml",
		"multiple_keys":                 "functional-tests/res/multiple_keys.yaml",
	}

	for name, file := range files {
		t.Run(name, func(t *testing.T) {
			enc, err := os.ReadFile(filepath.Join(up, file))
			if err != nil {
				t.Fatal(err)
			}

			dataKey, err := pgpDataKey(enc, keyring)
			if err != nil {
				t.Fatal(err)
			}

			got, err := core.DecryptYAML(enc, func(tree *sops.Tree) {
				tree.Metadata.DataKey = dataKey
			})
			if err != nil {
				t.Fatal(err)
			}

			want, err := os.ReadFile("../testdata/golden/upstream/" + name + ".plain.yaml")
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(got, want) {
				t.Fatalf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func pgpKeyring(t *testing.T, path string) openpgp.EntityList {
	t.Helper()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	keyring, err := openpgp.ReadArmoredKeyRing(f)
	if err != nil {
		t.Fatal(err)
	}

	return keyring
}

// pgpDataKey decrypts the data key of an upstream test file: per key group
// the first PGP key that works, Shamir combined for several groups.
func pgpDataKey(enc []byte, keyring openpgp.EntityList) ([]byte, error) {
	tree, err := upyaml.NewStore(&upconfig.YAMLStoreConfig{}).LoadEncryptedFile(enc)
	if err != nil {
		return nil, err
	}

	parts := make([][]byte, 0, len(tree.Metadata.KeyGroups))

	for _, group := range tree.Metadata.KeyGroups {
		var part []byte

		for _, key := range group {
			pgpKey, ok := key.(*uppgp.MasterKey)
			if !ok {
				continue
			}

			part, err = pgpDecrypt(pgpKey.EncryptedKey, keyring)
			if err == nil {
				break
			}
		}

		if part == nil {
			return nil, fmt.Errorf("no PGP key of a group could be decrypted: %w", err)
		}

		parts = append(parts, part)
	}

	if len(parts) == 1 {
		return parts[0], nil
	}

	return upshamir.Combine(parts)
}

func pgpDecrypt(armored string, keyring openpgp.EntityList) ([]byte, error) {
	block, err := armor.Decode(strings.NewReader(armored))
	if err != nil {
		return nil, err
	}

	md, err := openpgp.ReadMessage(block.Body, keyring, nil, nil)
	if err != nil {
		return nil, err
	}

	return io.ReadAll(md.UnverifiedBody)
}
