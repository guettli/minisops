#!/usr/bin/env bash
# Writes the golden files in testdata/golden/, using the real sops CLI
# (version in mise.toml) and the test files of getsops/sops (version in
# upstream.env):
#
# upstream/NAME.plain.yaml  `sops decrypt` of the PGP encrypted test files of
#                           getsops/sops, with upstream's PGP test key. The
#                           compat module decrypts the upstream files with
#                           minisops and compares.
# age/NAME.MODE.sops.yaml   upstream's plaintext test files (and
#                           testdata/secret.yaml), encrypted by `sops encrypt`
#                           with upstream's age test keys.
# age/NAME.MODE.plain.yaml  `sops decrypt` of the above. minisops_test.go
#                           decrypts the .sops.yaml and compares.
#
# Run it after changing upstream.env or the sops version in mise.toml.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
# shellcheck source=../upstream.env
source upstream.env

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
up=$(cd "$tmp" && go mod download -json "github.com/getsops/sops/v3@$SOPS_VERSION" | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p')

# Resolve the binaries here: mise only knows the versions inside the repo.
sops_bin=$(mise which sops)
age_keygen=$(mise which age-keygen)
sops() { "$sops_bin" "$@"; }

export GNUPGHOME=$tmp/gnupg
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --import "$up/pgp/sops_functional_tests_key.asc" 2>/dev/null

export SOPS_AGE_KEY_FILE=$repo/testdata/upstream-test-keys.txt
recipients=$(grep '^AGE-' "$SOPS_AGE_KEY_FILE" | "$age_keygen" -y | paste -sd,)

rm -rf testdata/golden
mkdir -p testdata/golden/upstream testdata/golden/age "$tmp/in"

# Upstream's encrypted test files (PGP). no_mac.yaml has no MAC, it is
# decrypted with --ignore-mac by upstream; minisops always checks the MAC.
for f in example.yaml functional-tests/res/comments.enc.yaml \
	functional-tests/res/comments_unencrypted_comments.yaml \
	functional-tests/res/format.enc.yaml functional-tests/res/multiple_keys.yaml; do
	name=$(basename "$f" .yaml)
	name=${name%.enc}
	sops decrypt --input-type yaml --output-type yaml "$up/$f" >"testdata/golden/upstream/$name.plain.yaml"
	cp "testdata/golden/upstream/$name.plain.yaml" "$tmp/in/$name.yaml"
done

# Upstream's plaintext test files.
for f in functional-tests/res/plainfile.yaml functional-tests/res/comments.yaml \
	functional-tests/res/comments_list.yaml; do
	cp "$up/$f" "$tmp/in/upstream_$(basename "$f")"
done

cp testdata/secret.yaml "$tmp/in/secret.yaml"

# mode -> extra lines for the creation rule in .sops.yaml
declare -A modes=(
	[default]=""
	[regex]="encrypted_regex: ^(data|stringData|hello|example_.*|.*key.*)$"
	[maconly]=$'encrypted_regex: ^(data|stringData|hello|example_.*|.*key.*)$\n    mac_only_encrypted: true'
)

for mode in "${!modes[@]}"; do
	cat >"$tmp/in/.sops.yaml" <<EOF
creation_rules:
  - age: $recipients
    ${modes[$mode]}
EOF
	for in in "$tmp"/in/*.yaml; do
		name=$(basename "$in" .yaml)
		enc=testdata/golden/age/$name.$mode.sops.yaml
		(cd "$tmp/in" && sops encrypt "$name.yaml") >"$enc"
		sops decrypt "$enc" >"testdata/golden/age/$name.$mode.plain.yaml"
	done
done
