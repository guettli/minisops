package minisops_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/guettli/minisops"
)

const keysFile = "testdata/upstream-test-keys.txt"

// Recipients of the identities in keysFile (age-keygen -y).
var testRecipients = []string{
	"age1lzd99uklcjnc0e7d860axevet2cz99ce9pq6tzuzd05l5nr28ams36nvun",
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

func encryptModes() map[string]minisops.EncryptOptions {
	regex := "^(data|stringData|hello|example_.*|.*key.*)$"

	return map[string]minisops.EncryptOptions{
		"default": {Recipients: testRecipients},
		"regex":   {Recipients: testRecipients, EncryptedRegex: regex},
		"maconly": {Recipients: testRecipients, EncryptedRegex: regex, MACOnlyEncrypted: true},
	}
}

// TestEncryptRoundtrip encrypts the golden plaintexts with minisops, then
// decrypts them with minisops and (if available) with the sops CLI.
func TestEncryptRoundtrip(t *testing.T) {
	t.Parallel()

	ids := identities(t)
	sopsBin := sopsBinary(t)

	plains, err := filepath.Glob("testdata/golden/age/*.default.plain.yaml")
	if err != nil {
		t.Fatal(err)
	}

	for _, plainFile := range plains {
		plain := readFile(t, plainFile)

		for mode, opts := range encryptModes() {
			t.Run(filepath.Base(plainFile)+"/"+mode, func(t *testing.T) {
				t.Parallel()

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
