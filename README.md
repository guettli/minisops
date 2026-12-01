# minisops: SOPS with age, without the cloud SDKs

minisops is a Go library that encrypts and decrypts
[SOPS](https://github.com/getsops/sops) files (YAML) with
[age](https://age-encryption.org) keys.

The files are compatible with the sops CLI: `sops decrypt` reads what
minisops writes, and minisops reads what `sops encrypt` writes with age keys.

minisops is not affiliated with the SOPS project.

## Why

The Go module `github.com/getsops/sops/v3` imports every key backend: AWS,
GCP, Azure, HashiCorp Vault, Huawei Cloud and PGP. If you only use age, you
still compile all of them and get their CVE reports. See
[getsops/sops#2157](https://github.com/getsops/sops/issues/2157).

| | getsops/sops/v3 | minisops |
|---|---|---|
| non-std Go packages (`go list -deps`) | 770 (`decrypt` package) | 36 |
| minimal decrypt binary (stripped) | 43.7 MB | 5.4 MB |
| key backends | all | age (X25519, post-quantum hybrid, SSH, plugins) |
| file formats | YAML, JSON, dotenv, INI, binary | YAML |

## Usage

```go
import "github.com/guettli/minisops"

enc, err := minisops.EncryptYAML(plain, minisops.EncryptOptions{
	Recipients:       []string{"age1..."},
	EncryptedRegex:   "^(data|stringData)$", // optional, like .sops.yaml
	MACOnlyEncrypted: true,                  // optional
})

// Identities from SOPS_AGE_KEY, SOPS_AGE_KEY_FILE, ~/.config/sops/age/keys.txt, ...
plain, err := minisops.DecryptYAML(enc)

// Or explicit identities:
ids, err := minisops.ParseIdentities(keysTxt)
plain, err = minisops.DecryptYAML(enc, ids...)
```

`EncryptOptions` supports the same encryption rules as `.sops.yaml`:
`UnencryptedSuffix` (default `_unencrypted`), `EncryptedSuffix`,
`UnencryptedRegex`, `EncryptedRegex`, `UnencryptedCommentRegex` and
`EncryptedCommentRegex`, plus `MACOnlyEncrypted`.

## How it stays compatible

minisops does not reimplement SOPS. The code in `internal/` is copied from
getsops/sops by [`scripts/sync-upstream.sh`](scripts/sync-upstream.sh):

- `sops.go`, `aes/`, `age/`, `keys/`, `shamir/`, `stores/` and `stores/yaml/`
  are copied with their unit tests. Only the imports are rewritten.
- The script drops whole declarations that minisops does not need (key
  services, other key backends). [`patches/`](patches) holds the few changes
  that are left.
- Logging, audit and config are replaced by small stand-ins in
  `internal/logrus`, `internal/logging`, `internal/audit` and
  `internal/config`. A library should not log, and the real packages pull in
  logrus, PostgreSQL and every key backend.
- Own code: the public API ([`minisops.go`](minisops.go)), the data key
  handling without key services ([`internal/sops/datakey.go`](internal/sops/datakey.go))
  and the decrypt flow ([`internal/core`](internal/core)).

Each copied file starts with a link to its upstream source. The upstream
version is in [`upstream.env`](upstream.env). CI checks that `internal/`
equals the output of the script. The script fails if:

- a patch or a dropped declaration no longer applies,
- upstream added a file in a copied directory,
- upstream changed the code that minisops reimplements (hashes in
  [`upstream-reimplemented.sha256`](upstream-reimplemented.sha256)),
- the sops version in `mise.toml` or `compat/go.mod` differs from `upstream.env`.

Tests:

- The unit tests of getsops/sops for the copied code.
- `testdata/golden/age/`: upstream's plaintext test files (and a Kubernetes
  Secret), encrypted by the real `sops` CLI with upstream's age test keys
  (X25519 and post-quantum), plus what `sops decrypt` returns. One set per
  creation rule in `testdata/golden/modes/`: every encryption rule,
  `mac_only_encrypted`, Shamir with two key groups, and an age key next to a
  PGP key. minisops must decrypt them to the same bytes.
  [`scripts/gen-golden.sh`](scripts/gen-golden.sh) regenerates them.
- minisops encrypts the same plaintexts with the same rules. `sops decrypt`
  (CLI) must read them, and the files must equal those of `sops encrypt`
  except for ciphertexts, IVs, encrypted data keys and the timestamp.
- [`compat/`](compat) is a separate Go module (so you never download it as a
  dependency). It tests in both directions against the getsops/sops library,
  and decrypts upstream's own PGP-encrypted test files: the data key is
  unwrapped with upstream's PGP test key, everything else is done by minisops.
  Renovate bumps the sops version (upstream.env, mise.toml and compat/go.mod
  in one PR), so new sops releases are tested.

## Updating to a new sops release

```terminal
# Set the new version in upstream.env, mise.toml (sops) and compat/go.mod
# (Renovate opens one PR for all three; CI fails until the scripts ran).
scripts/sync-upstream.sh   # fix patches/, port reimplemented changes, update upstream-reimplemented.sha256
scripts/gen-golden.sh
git diff
```

## Limits

- YAML only. JSON, dotenv, INI and binary files are not supported (yet).
- age only. Files that also have other keys (PGP, KMS) can be decrypted with
  the age key; the other keys are ignored.
- Like sops, the ciphertext reveals the length of each value.

## License

[MPL-2.0](LICENSE), like getsops/sops, whose code is in `internal/`.
`internal/shamir` is from HashiCorp Vault, see its [LICENSE](internal/shamir/LICENSE).
Parts of `internal/age` are from [age](https://github.com/FiloSottile/age)
(BSD-3-Clause), see [LICENSE-age](internal/age/LICENSE-age).
