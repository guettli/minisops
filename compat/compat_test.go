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
	upversion "github.com/getsops/sops/v3/version"
	"github.com/guettli/minisops"
	"github.com/guettli/minisops/internal/core"
	"github.com/guettli/minisops/internal/sops"
	"go.yaml.in/yaml/v3"
)

const keysFile = "../testdata/upstream-test-keys.txt"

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

type rule struct {
	Age                     string `yaml:"age"`
	UnencryptedSuffix       string `yaml:"unencrypted_suffix"`
	EncryptedSuffix         string `yaml:"encrypted_suffix"`
	UnencryptedRegex        string `yaml:"unencrypted_regex"`
	EncryptedRegex          string `yaml:"encrypted_regex"`
	UnencryptedCommentRegex string `yaml:"unencrypted_comment_regex"`
	EncryptedCommentRegex   string `yaml:"encrypted_comment_regex"`
	MACOnlyEncrypted        bool   `yaml:"mac_only_encrypted"`
	KeyGroups               []any  `yaml:"key_groups"`
}

type testCase struct {
	name  string
	plain []byte
	opts  minisops.EncryptOptions
}

// testCases: every golden plaintext in every golden mode that
// EncryptOptions can express (see scripts/gen-golden.sh).
func testCases(t *testing.T) []testCase {
	t.Helper()

	modes, err := filepath.Glob("../testdata/golden/modes/*.yaml")
	if err != nil || len(modes) == 0 {
		t.Fatalf("no golden modes: %v", err)
	}

	var cases []testCase

	for _, m := range modes {
		b, err := os.ReadFile(m)
		if err != nil {
			t.Fatal(err)
		}

		var r rule

		err = yaml.Unmarshal(b, &r)
		if err != nil {
			t.Fatalf("%s: %v", m, err)
		}

		if len(r.KeyGroups) > 0 {
			continue
		}

		mode := strings.TrimSuffix(filepath.Base(m), ".yaml")

		plains, err := filepath.Glob("../testdata/golden/age/*." + mode + ".plain.yaml")
		if err != nil || len(plains) == 0 {
			t.Fatalf("no golden files for %s: %v", mode, err)
		}

		for _, p := range plains {
			plain, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}

			cases = append(cases, testCase{
				name:  filepath.Base(p),
				plain: plain,
				opts: minisops.EncryptOptions{
					Recipients:              strings.Split(r.Age, ","),
					UnencryptedSuffix:       r.UnencryptedSuffix,
					EncryptedSuffix:         r.EncryptedSuffix,
					UnencryptedRegex:        r.UnencryptedRegex,
					EncryptedRegex:          r.EncryptedRegex,
					UnencryptedCommentRegex: r.UnencryptedCommentRegex,
					EncryptedCommentRegex:   r.EncryptedCommentRegex,
					MACOnlyEncrypted:        r.MACOnlyEncrypted,
				},
			})
		}
	}

	return cases
}

// TestUpstreamDecryptsMinisops: the sops library decrypts what minisops
// encrypts.
func TestUpstreamDecryptsMinisops(t *testing.T) {
	setKeyFileEnv(t)

	for _, tc := range testCases(t) {
		enc, err := minisops.EncryptYAML(tc.plain, tc.opts)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}

		got, err := decrypt.Data(enc, "yaml")
		if err != nil {
			t.Fatalf("%s: upstream decrypt: %v\n%s", tc.name, err, enc)
		}

		if !bytes.Equal(got, tc.plain) {
			t.Errorf("%s: got:\n%s\nwant:\n%s", tc.name, got, tc.plain)
		}
	}
}

// TestMinisopsDecryptsUpstream: minisops decrypts what the sops library
// encrypts (like EncryptTree in upstream cmd/sops/common).
func TestMinisopsDecryptsUpstream(t *testing.T) {
	setKeyFileEnv(t)

	for _, tc := range testCases(t) {
		enc, err := upstreamEncrypt(tc.plain, tc.opts)
		if err != nil {
			t.Fatalf("%s: upstream encrypt: %v", tc.name, err)
		}

		got, err := minisops.DecryptYAML(enc)
		if err != nil {
			t.Fatalf("%s: %v\n%s", tc.name, err, enc)
		}

		if !bytes.Equal(got, tc.plain) {
			t.Errorf("%s: got:\n%s\nwant:\n%s", tc.name, got, tc.plain)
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

	unencryptedSuffix := opts.UnencryptedSuffix
	if opts.UnencryptedSuffix == "" && opts.EncryptedSuffix == "" && opts.UnencryptedRegex == "" &&
		opts.EncryptedRegex == "" && opts.UnencryptedCommentRegex == "" && opts.EncryptedCommentRegex == "" {
		unencryptedSuffix = upsops.DefaultUnencryptedSuffix
	}

	tree := upsops.Tree{
		Branches: branches,
		Metadata: upsops.Metadata{
			KeyGroups:               []upsops.KeyGroup{group},
			UnencryptedSuffix:       unencryptedSuffix,
			EncryptedSuffix:         opts.EncryptedSuffix,
			UnencryptedRegex:        opts.UnencryptedRegex,
			EncryptedRegex:          opts.EncryptedRegex,
			UnencryptedCommentRegex: opts.UnencryptedCommentRegex,
			EncryptedCommentRegex:   opts.EncryptedCommentRegex,
			MACOnlyEncrypted:        opts.MACOnlyEncrypted,
			Version:                 upversion.Version,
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
