#!/usr/bin/env bash
# resolve-binary.sh — resolve and download the selektron release binary
# for the composite Action in ../action.yml (SLK-01).
#
# Accepted github.action_ref forms (anything else fails closed, exit 4,
# before any download):
#   v<MAJOR>.<MINOR>.<PATCH>[-<prerelease>]   short release tag
#   refs/tags/v<MAJOR>.<MINOR>.<PATCH>[-<prerelease>]
#   <40 hex chars>                            commit SHA pin (the form
#                                             `selektron hygiene` requires)
#
# SHA -> release resolution: a commit SHA names no release, so the tag is
# derived from the pinned tree itself — `version` under
# [workspace.package] in ${ACTION_PATH}/Cargo.toml, i.e. the exact tree
# the caller pinned — giving tag "v<version>". This is local and
# deterministic: no GitHub API call, no token, no JSON parsing. It relies
# on the project invariant that release tag v<X> is cut from a tree whose
# workspace version is <X> (version coherence, enforced by
# `selektron hygiene`); the tag form is checked against the same
# invariant, and after download the binary must report
# "selektron <version>" via --version, so a mismatched release fails
# closed instead of running. Residual limit: if a caller pins a SHA that
# is not the tagged commit but shares its workspace version, the binary
# of release v<version> is what runs; pin the tagged commit's SHA for
# exact correspondence.
#
# Authenticity (SLK-14): SHA256SUMS.txt comes from the same release as
# the binary, so it proves integrity, not origin. Before the binary is
# made executable, its GitHub Artifact Attestation (OIDC build
# provenance published by release.yml) is verified with
# `gh attestation verify`, pinned to this repository and to the
# release workflow as signer. Missing gh, missing attestation, or a
# failed verification all fail closed (exit 4) — a binary whose
# checksum was recalculated by an attacker still does not run.
#
# Inputs arrive exclusively via env (never interpolated into run:):
#   INPUT_BINARY_PATH  optional local binary override (skips download)
#   ACTION_REPOSITORY  github.action_repository, e.g. sektronium/selektron
#   ACTION_REF         github.action_ref
#   ACTION_PATH        github.action_path (checked-out Action tree)
#   RUNNER_TEMP        scratch dir provided by the runner
#   GITHUB_OUTPUT      step output file; receives path=<binary>
#   GH_TOKEN           caller token, used only by `gh attestation verify`
#
# Offline smoke test: scripts/smoke-action-ref.sh (stub curl + fixture).
set -euo pipefail

fail() {
  echo "::error::$1"
  exit 4
}

if [ -n "${INPUT_BINARY_PATH:-}" ]; then
  # A-28 guard: binary-path intentionally bypasses release download,
  # SHA256SUMS verification and attestation verification ONLY for local
  # testing with a locally built binary. `selektron hygiene` forbids
  # `binary-path:` in workflows; never set this input in production
  # workflows. (D-03: the former demo-workflow exception is gone —
  # that workflow no longer exists.)
  if [ ! -x "${INPUT_BINARY_PATH}" ]; then
    fail "binary-path '${INPUT_BINARY_PATH}' is not an executable file."
  fi
  echo "path=${INPUT_BINARY_PATH}" >> "${GITHUB_OUTPUT}"
  exit 0
fi

# The repository is interpolated into the download URL; accept only the
# owner/name shape GitHub itself allows.
if ! [[ "${ACTION_REPOSITORY:-}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  fail "action repository '${ACTION_REPOSITORY:-}' is not in owner/name form; refusing to build a download URL."
fi

# Workspace version of the pinned tree (see header). Parsed strictly from
# the [workspace.package] section; missing or malformed fails closed.
cargo_toml="${ACTION_PATH:-}/Cargo.toml"
if [ -z "${ACTION_PATH:-}" ] || [ ! -f "${cargo_toml}" ]; then
  fail "cannot read ${cargo_toml} to resolve the release for ref '${ACTION_REF:-}'; reference the Action by release tag or commit SHA, or use binary-path for a locally built binary."
fi
version="$(awk '
  /^\[workspace\.package\][[:space:]]*$/ { in_section = 1; next }
  /^\[/ { in_section = 0 }
  in_section && /^version[[:space:]]*=[[:space:]]*"/ {
    line = $0
    sub(/^version[[:space:]]*=[[:space:]]*"/, "", line)
    sub(/".*$/, "", line)
    print line
    exit
  }
' "${cargo_toml}")"
if ! [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  fail "workspace version '${version}' in ${cargo_toml} is missing or malformed; refusing to guess a release tag."
fi

# Classify the ref. A branch ref (main, refs/heads/main), an empty ref, a
# short/invalid SHA, or a malformed tag has no matching release asset;
# fail closed instead of guessing, without downloading anything.
tag_re='v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?'
if [[ "${ACTION_REF:-}" =~ ^(${tag_re})$ ]]; then
  tag="${BASH_REMATCH[1]}"
elif [[ "${ACTION_REF:-}" =~ ^refs/tags/(${tag_re})$ ]]; then
  tag="${BASH_REMATCH[1]}"
elif [[ "${ACTION_REF:-}" =~ ^[0-9a-fA-F]{40}$ ]]; then
  tag="v${version}"
  echo "Action pinned by commit SHA ${ACTION_REF}; resolving release ${tag} from the pinned tree's workspace version."
else
  fail "This Action must be referenced by a release tag (e.g. ${ACTION_REPOSITORY}@v${version}) or by the 40-character commit SHA of a release tag; ref '${ACTION_REF:-}' has no matching release. Use binary-path to point at a locally built binary instead."
fi

# Version coherence: the tag must be the pinned tree's own version
# (a prerelease suffix on the tag is the only allowed difference).
if [ "${tag}" != "v${version}" ] && [[ "${tag}" != "v${version}-"* ]]; then
  fail "release tag '${tag}' does not match workspace version '${version}' in the pinned tree; refusing to download a mismatched release."
fi

bin_dir="${RUNNER_TEMP}/selektron-bin"
mkdir -p "${bin_dir}"
base_url="https://github.com/${ACTION_REPOSITORY}/releases/download/${tag}"
echo "Downloading selektron ${tag} from ${base_url}"
curl -fsSL --proto '=https' -o "${bin_dir}/selektron-x86_64-unknown-linux-musl" "${base_url}/selektron-x86_64-unknown-linux-musl"
curl -fsSL --proto '=https' -o "${bin_dir}/SHA256SUMS.txt" "${base_url}/SHA256SUMS.txt"
# Exactly one checksum line for the binary, in sha256sum output format.
sum_lines="$(grep -Ec '^[0-9a-f]{64} [ *]selektron-x86_64-unknown-linux-musl$' "${bin_dir}/SHA256SUMS.txt" || true)"
if [ "${sum_lines}" != "1" ]; then
  fail "SHA256SUMS.txt for ${tag} has ${sum_lines} checksum lines for selektron-x86_64-unknown-linux-musl (expected exactly 1); refusing to run an unverified binary."
fi
if ! (cd "${bin_dir}" && grep -E '^[0-9a-f]{64} [ *]selektron-x86_64-unknown-linux-musl$' SHA256SUMS.txt | sha256sum -c -); then
  fail "SHA-256 verification failed for selektron-x86_64-unknown-linux-musl from release ${tag}; refusing to run an unverified binary."
fi
# SLK-14 authenticity: verify the OIDC build-provenance attestation
# published by release.yml, pinned to this repository and signer
# workflow. Fail closed if gh is unavailable or verification fails —
# integrity (above) is not authenticity.
if ! command -v gh >/dev/null 2>&1; then
  fail "gh CLI not found; cannot verify the build-provenance attestation for release ${tag}; refusing to run an unverified binary."
fi
if ! gh attestation verify "${bin_dir}/selektron-x86_64-unknown-linux-musl" \
      --repo "${ACTION_REPOSITORY}" \
      --signer-workflow "${ACTION_REPOSITORY}/.github/workflows/release.yml" \
      --deny-self-hosted-runners; then
  fail "build-provenance attestation verification failed for selektron-x86_64-unknown-linux-musl from release ${tag}; refusing to run an unverified binary."
fi
chmod +x "${bin_dir}/selektron-x86_64-unknown-linux-musl"
# Coherence: the downloaded binary must be the version the pinned tree
# declares. Catches a release whose assets were built from another tree.
reported="$("${bin_dir}/selektron-x86_64-unknown-linux-musl" --version)"
if [ "${reported}" != "selektron ${version}" ]; then
  fail "downloaded binary reports '${reported}', expected 'selektron ${version}' for release ${tag}; refusing to run a mismatched binary."
fi
echo "path=${bin_dir}/selektron-x86_64-unknown-linux-musl" >> "${GITHUB_OUTPUT}"
