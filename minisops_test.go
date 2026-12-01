package minisops_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/guettli/minisops"
	"go.yaml.in/yaml/v3"
)

const keysFile = "testdata/upstream-test-keys.txt"

// X25519 recipient of the first identity in keysFile (age-keygen -y). The
// post-quantum recipient is read from testdata/golden/modes/default.yaml.
const x25519Recipient = "age1lzd99uklcjnc0e7d860axevet2cz99ce9pq6tzuzd05l5nr28ams36nvun"

var testRecipients = []string{x25519Recipient}

// rule is a creation rule of .sops.yaml, as written by scripts/gen-golden.sh
// to testdata/golden/modes/MODE.yaml.
//
//nolint:tagliatelle // the keys of .sops.yaml creation rules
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

// encryptModes returns the golden modes that EncryptOptions can express
// (not key groups), with the same options as the creation rule.
func encryptModes(t *testing.T) map[string]minisops.EncryptOptions {
	t.Helper()

	files, err := filepath.Glob("testdata/golden/modes/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no golden modes, run scripts/gen-golden.sh: %v", err)
	}

	modes := map[string]minisops.EncryptOptions{}

	for _, f := range files {
		var r rule

		err := yaml.Unmarshal(readFile(t, f), &r)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}

		if len(r.KeyGroups) > 0 {
			continue
		}

		modes[strings.TrimSuffix(filepath.Base(f), ".yaml")] = minisops.EncryptOptions{
			Recipients:              strings.Split(r.Age, ","),
			UnencryptedSuffix:       r.UnencryptedSuffix,
			EncryptedSuffix:         r.EncryptedSuffix,
			UnencryptedRegex:        r.UnencryptedRegex,
			EncryptedRegex:          r.EncryptedRegex,
			UnencryptedCommentRegex: r.UnencryptedCommentRegex,
			EncryptedCommentRegex:   r.EncryptedCommentRegex,
			MACOnlyEncrypted:        r.MACOnlyEncrypted,
		}
	}

	return modes
}

func identities(t *testing.T) []age.Identity {
	t.Helper()

	b, err := os.ReadFile(keysFile)
	if err != nil {
		t.Fatal(err)
	}

	ids, err := minisops.ParseIdentities(string(b))
	if err != nil {
		t.Fatal(err)
	}

	return ids
}

func goldenFiles(t *testing.T) []string {
	t.Helper()

	files, err := filepath.Glob("testdata/golden/age/*.sops.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if len(files) == 0 {
		t.Fatal("no golden files, run scripts/gen-golden.sh")
	}

	return files
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

// TestDecryptGolden decrypts files written by `sops encrypt` and compares
// with the output of `sops decrypt`.
func TestDecryptGolden(t *testing.T) {
	t.Parallel()

	ids := identities(t)

	for _, enc := range goldenFiles(t) {
		t.Run(filepath.Base(enc), func(t *testing.T) {
			t.Parallel()

			got, err := minisops.DecryptYAML(readFile(t, enc), ids...)
			if err != nil {
				t.Fatal(err)
			}

			want := readFile(t, strings.TrimSuffix(enc, ".sops.yaml")+".plain.yaml")
			if !bytes.Equal(got, want) {
				t.Fatalf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// TestDecryptGolden_EachIdentity: every recipient alone can decrypt
// (X25519 and the post-quantum hybrid key).
func TestDecryptGolden_EachIdentity(t *testing.T) {
	t.Parallel()

	enc := readFile(t, "testdata/golden/age/secret.default.sops.yaml")

	for i, id := range identities(t) {
		_, err := minisops.DecryptYAML(enc, id)
		if err != nil {
			t.Errorf("identity %d: %v", i, err)
		}
	}
}

// TestDecryptGolden_ShamirNeedsBothGroups: with two key groups and
// threshold 2, one identity alone must not decrypt.
func TestDecryptGolden_ShamirNeedsBothGroups(t *testing.T) {
	t.Parallel()

	enc := readFile(t, "testdata/golden/age/secret.shamir.sops.yaml")

	ids := identities(t)

	for i, id := range ids {
		_, err := minisops.DecryptYAML(enc, id)
		if err == nil {
			t.Errorf("identity %d alone decrypted a file with two key groups", i)
		}
	}

	_, err := minisops.DecryptYAML(enc, ids...)
	if err != nil {
		t.Fatal(err)
	}
}

// TestDecryptGolden_IdentitiesFromEnv: without identities, they are loaded
// like the sops CLI does.
func TestDecryptGolden_IdentitiesFromEnv(t *testing.T) {
	abs, err := filepath.Abs(keysFile)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("SOPS_AGE_KEY_FILE", abs)

	_, err = minisops.DecryptYAML(readFile(t, "testdata/golden/age/secret.default.sops.yaml"))
	if err != nil {
		t.Fatal(err)
	}
}

// TestEncryptRoundtrip encrypts the golden plaintexts with minisops (in all
// golden modes), then decrypts them with minisops and (if available) with
// the sops CLI. The structure of the encrypted file (which values are
// encrypted, their types, the metadata) must equal the file of `sops encrypt`.
func TestEncryptRoundtrip(t *testing.T) {
	t.Parallel()

	ids := identities(t)
	sopsBin := sopsBinary(t)

	for mode, opts := range encryptModes(t) {
		encFiles, err := filepath.Glob("testdata/golden/age/*." + mode + ".sops.yaml")
		if err != nil || len(encFiles) == 0 {
			t.Fatalf("no golden files for mode %s: %v", mode, err)
		}

		for _, encFile := range encFiles {
			t.Run(filepath.Base(encFile), func(t *testing.T) {
				t.Parallel()

				plain := readFile(t, strings.TrimSuffix(encFile, ".sops.yaml")+".plain.yaml")

				enc, err := minisops.EncryptYAML(plain, opts)
				if err != nil {
					t.Fatal(err)
				}

				got, err := minisops.DecryptYAML(enc, ids...)
				if err != nil {
					t.Fatal(err)
				}

				if !bytes.Equal(got, plain) {
					t.Fatalf("minisops roundtrip differs. got:\n%s\nwant:\n%s", got, plain)
				}

				gotMasked, wantMasked := maskRandom(enc), maskRandom(readFile(t, encFile))
				if gotMasked != wantMasked {
					t.Fatalf("structure differs from sops encrypt. got:\n%s\nwant:\n%s", gotMasked, wantMasked)
				}

				if sopsBin == "" {
					return
				}

				got = sopsDecrypt(t, sopsBin, enc)
				if !bytes.Equal(got, plain) {
					t.Fatalf("sops decrypt differs. got:\n%s\nwant:\n%s\nencrypted:\n%s", got, plain, enc)
				}
			})
		}
	}
}

var (
	encValue    = regexp.MustCompile(`ENC\[AES256_GCM,data:[^,]*,iv:[^,]*,tag:[^,]*,type:(\w+)\]`)
	ageArmor    = regexp.MustCompile(`(?s)-----BEGIN AGE ENCRYPTED FILE-----.*?-----END AGE ENCRYPTED FILE-----`)
	lastModTime = regexp.MustCompile(`lastmodified: "[^"]*"`)
)

// maskRandom removes what differs on every encryption: ciphertexts, IVs,
// tags, the encrypted data keys and the timestamp.
func maskRandom(enc []byte) string {
	s := encValue.ReplaceAllString(string(enc), "ENC[type:$1]")
	s = ageArmor.ReplaceAllString(s, "AGE")

	return lastModTime.ReplaceAllString(s, "lastmodified: X")
}

// sopsBinary returns the sops CLI, or "" if it is not installed. In CI it
// must be installed (mise.toml).
func sopsBinary(t *testing.T) string {
	t.Helper()

	path, err := exec.LookPath("sops")
	if err == nil {
		return path
	}

	if os.Getenv("CI") != "" {
		t.Fatal("sops CLI not found, but CI is set")
	}

	t.Log("sops CLI not found, skipping the cross-check with sops decrypt")

	return ""
}

func sopsDecrypt(t *testing.T, sopsBin string, enc []byte) []byte {
	t.Helper()

	abs, err := filepath.Abs(keysFile)
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), sopsBin, "decrypt", "--input-type", "yaml", "--output-type", "yaml", "/dev/stdin")
	cmd.Stdin = bytes.NewReader(enc)

	cmd.Env = append(os.Environ(), "SOPS_AGE_KEY_FILE="+abs)

	var stderr bytes.Buffer

	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("sops decrypt: %v\n%s", err, stderr.String())
	}

	return out
}

func TestDecrypt_DetectsTampering(t *testing.T) {
	t.Parallel()

	ids := identities(t)
	plain := readFile(t, "testdata/secret.yaml")

	enc, err := minisops.EncryptYAML(plain, minisops.EncryptOptions{Recipients: testRecipients})
	if err != nil {
		t.Fatal(err)
	}

	// Swap two encrypted values: each one is still valid ciphertext, but
	// bound to its path (additional data), so decryption must fail.
	lines := strings.Split(string(enc), "\n")

	var encLines []int

	for i, l := range lines {
		if strings.Contains(l, ": ENC[") && strings.HasPrefix(l, "    ") && !strings.Contains(l, "mac:") {
			encLines = append(encLines, i)
		}
	}

	if len(encLines) < 2 {
		t.Fatalf("expected encrypted values:\n%s", enc)
	}

	a, b := encLines[0], encLines[1]
	keyA, valA, _ := strings.Cut(lines[a], ": ")
	keyB, valB, _ := strings.Cut(lines[b], ": ")
	lines[a], lines[b] = keyA+": "+valB, keyB+": "+valA

	_, err = minisops.DecryptYAML([]byte(strings.Join(lines, "\n")), ids...)
	if err == nil {
		t.Fatal("swapped values must not decrypt")
	}
}

// TestMACOnlyEncrypted: plaintext values can change without breaking the
// file, but only with MACOnlyEncrypted.
func TestMACOnlyEncrypted(t *testing.T) {
	t.Parallel()

	ids := identities(t)
	plain := readFile(t, "testdata/secret.yaml")

	for _, macOnly := range []bool{true, false} {
		enc, err := minisops.EncryptYAML(plain, minisops.EncryptOptions{
			Recipients:       testRecipients,
			EncryptedRegex:   "^(data|stringData)$",
			MACOnlyEncrypted: macOnly,
		})
		if err != nil {
			t.Fatal(err)
		}

		edited := bytes.Replace(enc, []byte("app: example"), []byte("app: changed"), 1)
		if bytes.Equal(edited, enc) {
			t.Fatalf("label not found in:\n%s", enc)
		}

		_, err = minisops.DecryptYAML(edited, ids...)
		if macOnly && err != nil {
			t.Errorf("MACOnlyEncrypted: label edit must not break the file: %v", err)
		}

		if !macOnly && (err == nil || !strings.Contains(err.Error(), "MAC mismatch")) {
			t.Errorf("without MACOnlyEncrypted a label edit must be a MAC mismatch, got %v", err)
		}
	}
}

func TestEncrypt_Errors(t *testing.T) {
	t.Parallel()

	plain := readFile(t, "testdata/secret.yaml")

	for name, opts := range map[string]minisops.EncryptOptions{
		"no recipients": {},
		"bad recipient": {Recipients: []string{"age1nope"}},
		"two rules":     {Recipients: testRecipients, EncryptedRegex: "a", UnencryptedSuffix: "_x"},
	} {
		_, err := minisops.EncryptYAML(plain, opts)
		if err == nil {
			t.Errorf("%s: want error", name)
		}
	}

	enc := readFile(t, "testdata/golden/age/secret.default.sops.yaml")

	_, err := minisops.EncryptYAML(enc, minisops.EncryptOptions{Recipients: testRecipients})
	if err == nil {
		t.Error("encrypting an encrypted file must fail")
	}
}

func TestDecrypt_WrongIdentity(t *testing.T) {
	t.Parallel()

	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}

	_, err = minisops.DecryptYAML(readFile(t, "testdata/golden/age/secret.default.sops.yaml"), other)
	if err == nil {
		t.Fatal("want error for a wrong identity")
	}
}

// TestDecrypt_ErrorHidesValues: a plaintext value added to an encrypted
// file by hand must not show up in the error.
func TestDecrypt_ErrorHidesValues(t *testing.T) {
	t.Parallel()

	enc := readFile(t, "testdata/golden/age/secret.regex.sops.yaml")

	edited := bytes.Replace(enc, []byte("stringData:\n"), []byte("stringData:\n    added: hunter2-plaintext\n"), 1)
	if bytes.Equal(edited, enc) {
		t.Fatalf("no stringData in:\n%s", enc)
	}

	_, err := minisops.DecryptYAML(edited, identities(t)...)
	if err == nil {
		t.Fatal("want error")
	}

	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error leaks the value: %v", err)
	}
}
