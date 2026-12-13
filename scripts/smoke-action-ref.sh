#!/usr/bin/env bash
# smoke-action-ref.sh — offline smoke test for scripts/resolve-binary.sh
# (SLK-01: Action must accept short tag, refs/tags/... and 40-hex SHA).
#
# No network and no GitHub runner: `curl` is shadowed by a stub that
# serves a local fixture "release" (fake binary + SHA256SUMS.txt) and
# logs every URL it is asked for, so invalid refs can be proven to
# download nothing; `gh` is shadowed by a stub that logs its arguments
# and succeeds/fails per GH_STUB_MODE, so the SLK-14 attestation gate
# can be proven to bite. Deterministic; safe to run anywhere with
# bash, coreutils and sha256sum.
#
# Limit: this exercises the resolution/download/checksum logic exactly
# as action.yml invokes it, but it does NOT prove what
# github.action_ref contains on a real runner, nor that a published
# release's assets match. That still needs a run from an external
# repository consuming the Action by tag and by SHA (acceptance step 2).
#
# Usage: bash scripts/smoke-action-ref.sh   (exit 0 = all cases pass)
set -uo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
resolver="${script_dir}/resolve-binary.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# --- Fixture: pinned Action tree (workspace version 0.1.0) -------------
action_path="${work}/action"
mkdir -p "${action_path}"
cat > "${action_path}/Cargo.toml" <<'EOF'
[workspace]
members = ["crates/selektron-cli"]

[workspace.package]
version = "0.1.0"
edition = "2021"

[workspace.lints.clippy]
unwrap_used = "deny"
EOF

# --- Fixture: release assets served by the curl stub -------------------
release_dir="${work}/release"
mkdir -p "${release_dir}"
cat > "${release_dir}/selektron-x86_64-unknown-linux-musl" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then echo "selektron 0.1.0"; exit 0; fi
echo "fixture binary" >&2; exit 0
EOF
chmod +x "${release_dir}/selektron-x86_64-unknown-linux-musl"
(cd "${release_dir}" && sha256sum selektron-x86_64-unknown-linux-musl > SHA256SUMS.txt)

# --- curl stub: logs URLs, serves fixture by basename, 404 otherwise ---
stub_bin="${work}/stub-bin"
mkdir -p "${stub_bin}"
cat > "${stub_bin}/curl" <<'EOF'
#!/usr/bin/env bash
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --proto) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
echo "${url}" >> "${CURL_LOG}"
src="${FIXTURE_RELEASE_DIR}/${url##*/}"
if [ ! -f "${src}" ]; then exit 22; fi
cp "${src}" "${out}"
EOF
chmod +x "${stub_bin}/curl"

# --- gh stub: logs args; GH_STUB_MODE=fail simulates missing/invalid
# attestation; anything else simulates a valid attestation. -----------
cat > "${stub_bin}/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "${GH_LOG}"
if [ "${GH_STUB_MODE:-ok}" = "fail" ]; then
  echo "no attestation found" >&2; exit 1
fi
exit 0
EOF
chmod +x "${stub_bin}/gh"

pass=0; fail_count=0
run_case() {
  # $1 label, $2 ACTION_REF, $3 expected exit, $4 expected downloads
  local label="$1" ref="$2" want_rc="$3" want_dl="$4"
  local case_dir="${work}/case-${label}"
  mkdir -p "${case_dir}/tmp"
  : > "${case_dir}/curl.log"; : > "${case_dir}/github_output"; : > "${case_dir}/gh.log"
  local rc=0
  env -i PATH="${stub_bin}:/usr/bin:/bin" HOME="${work}" \
    CURL_LOG="${case_dir}/curl.log" GH_LOG="${case_dir}/gh.log" GH_STUB_MODE="ok" \
    FIXTURE_RELEASE_DIR="${release_dir}" \
    INPUT_BINARY_PATH="" \
    ACTION_REPOSITORY="sektronium/selektron" \
    ACTION_REF="${ref}" \
    ACTION_PATH="${action_path}" \
    RUNNER_TEMP="${case_dir}/tmp" \
    GITHUB_OUTPUT="${case_dir}/github_output" \
    bash "${resolver}" > "${case_dir}/stdout" 2> "${case_dir}/stderr" || rc=$?
  local downloads
  downloads="$(grep -c . "${case_dir}/curl.log" || true)"
  local ok=1 why=""
  [ "${rc}" -eq "${want_rc}" ] || { ok=0; why="exit ${rc} != ${want_rc}"; }
  [ "${downloads}" -eq "${want_dl}" ] || { ok=0; why="${why} downloads ${downloads} != ${want_dl}"; }
  if [ "${want_rc}" -eq 0 ]; then
    grep -qx "path=${case_dir}/tmp/selektron-bin/selektron-x86_64-unknown-linux-musl" \
      "${case_dir}/github_output" || { ok=0; why="${why} path output missing/wrong"; }
    [ -x "${case_dir}/tmp/selektron-bin/selektron-x86_64-unknown-linux-musl" ] \
      || { ok=0; why="${why} binary not executable"; }
    grep -q '/releases/download/v0.1.0/selektron-x86_64-unknown-linux-musl$' \
      "${case_dir}/curl.log" || { ok=0; why="${why} binary URL not v0.1.0 release"; }
    grep -q '/releases/download/v0.1.0/SHA256SUMS.txt$' \
      "${case_dir}/curl.log" || { ok=0; why="${why} SHA256SUMS URL not v0.1.0 release"; }
    grep -q '^attestation verify .*selektron-x86_64-unknown-linux-musl --repo sektronium/selektron --signer-workflow sektronium/selektron/.github/workflows/release.yml' \
      "${case_dir}/gh.log" || { ok=0; why="${why} attestation verify not invoked as pinned"; }
  fi
  if [ "${ok}" -eq 1 ]; then
    pass=$((pass + 1)); echo "PASS ${label} (ref='${ref}' exit=${rc} downloads=${downloads})"
  else
    fail_count=$((fail_count + 1))
    echo "FAIL ${label} (ref='${ref}' exit=${rc} downloads=${downloads}):${why}"
    sed 's/^/    /' "${case_dir}/stdout" "${case_dir}/stderr"
  fi
}

sha40="0123456789abcdef0123456789abcdef01234567"
echo "== valid forms: must proceed, download 2 assets from v0.1.0 =="
run_case short-tag    "v0.1.0"            0 2
run_case full-tag     "refs/tags/v0.1.0"  0 2
run_case sha-pin      "${sha40}"          0 2
run_case sha-pin-upper "$(echo "${sha40}" | tr 'a-f' 'A-F')" 0 2
echo "== invalid forms: must exit 4 and download nothing =="
run_case empty        ""                  4 0
run_case branch       "main"              4 0
run_case branch-full  "refs/heads/main"   4 0
run_case short-sha    "abc123"            4 0
run_case malformed-tag "v1"               4 0
run_case tag-not-version "refs/tags/main" 4 0
run_case tag-injection 'v0.1.0;evil'     4 0
run_case sha-41       "${sha40}8"         4 0
run_case tag-tree-mismatch "v9.9.9"       4 0
run_case full-tag-mismatch "refs/tags/v0.2.0" 4 0

echo "== integrity negative controls: must fail after download =="
# Corrupt checksum fixture.
bad_release="${work}/release-badsum"; mkdir -p "${bad_release}"
cp "${release_dir}/selektron-x86_64-unknown-linux-musl" "${bad_release}/"
printf '%064d  selektron-x86_64-unknown-linux-musl\n' 0 > "${bad_release}/SHA256SUMS.txt"
# Wrong-version binary with a correct checksum for itself.
wrongver_release="${work}/release-wrongver"; mkdir -p "${wrongver_release}"
sed 's/selektron 0.1.0/selektron 9.9.9/' \
  "${release_dir}/selektron-x86_64-unknown-linux-musl" \
  > "${wrongver_release}/selektron-x86_64-unknown-linux-musl"
chmod +x "${wrongver_release}/selektron-x86_64-unknown-linux-musl"
(cd "${wrongver_release}" && sha256sum selektron-x86_64-unknown-linux-musl > SHA256SUMS.txt)
for variant in badsum wrongver; do
  case_dir="${work}/case-${variant}"; mkdir -p "${case_dir}/tmp"
  : > "${case_dir}/curl.log"; : > "${case_dir}/github_output"; : > "${case_dir}/gh.log"
  rc=0
  env -i PATH="${stub_bin}:/usr/bin:/bin" HOME="${work}" \
    CURL_LOG="${case_dir}/curl.log" GH_LOG="${case_dir}/gh.log" GH_STUB_MODE="ok" \
    FIXTURE_RELEASE_DIR="${work}/release-${variant}" \
    INPUT_BINARY_PATH="" ACTION_REPOSITORY="sektronium/selektron" \
    ACTION_REF="${sha40}" ACTION_PATH="${action_path}" \
    RUNNER_TEMP="${case_dir}/tmp" GITHUB_OUTPUT="${case_dir}/github_output" \
    bash "${resolver}" > "${case_dir}/stdout" 2> "${case_dir}/stderr" || rc=$?
  if [ "${rc}" -ne 0 ] && ! grep -q '^path=' "${case_dir}/github_output"; then
    pass=$((pass + 1)); echo "PASS integrity-${variant} (exit=${rc}, no path output)"
  else
    fail_count=$((fail_count + 1))
    echo "FAIL integrity-${variant} (exit=${rc})"; sed 's/^/    /' "${case_dir}/stdout" "${case_dir}/stderr"
  fi
done

echo "== binary-path override: unchanged behaviour =="
case_dir="${work}/case-binary-path"; mkdir -p "${case_dir}/tmp"
: > "${case_dir}/curl.log"; : > "${case_dir}/github_output"; : > "${case_dir}/gh.log"
rc=0
env -i PATH="${stub_bin}:/usr/bin:/bin" HOME="${work}" \
  CURL_LOG="${case_dir}/curl.log" GH_LOG="${case_dir}/gh.log" GH_STUB_MODE="ok" \
  FIXTURE_RELEASE_DIR="${release_dir}" \
  INPUT_BINARY_PATH="${release_dir}/selektron-x86_64-unknown-linux-musl" \
  ACTION_REPOSITORY="sektronium/selektron" ACTION_REF="" \
  ACTION_PATH="${action_path}" RUNNER_TEMP="${case_dir}/tmp" \
  GITHUB_OUTPUT="${case_dir}/github_output" \
  bash "${resolver}" > "${case_dir}/stdout" 2> "${case_dir}/stderr" || rc=$?
if [ "${rc}" -eq 0 ] && [ ! -s "${case_dir}/curl.log" ] \
   && grep -qx "path=${release_dir}/selektron-x86_64-unknown-linux-musl" "${case_dir}/github_output"; then
  pass=$((pass + 1)); echo "PASS binary-path (exit=0, downloads=0)"
else
  fail_count=$((fail_count + 1)); echo "FAIL binary-path (exit=${rc})"
fi

echo "== attestation negative controls (SLK-14): must fail closed =="
# (a) Valid checksum, attestation missing/invalid -> fail, no path.
# (b) Tampered binary with RECALCULATED checksum (attacker-controlled
#     SHA256SUMS.txt passes integrity) but no valid attestation -> fail.
#     Before SLK-14, case (b) would have run.
tampered_release="${work}/release-tampered"; mkdir -p "${tampered_release}"
sed 's/fixture binary/tampered binary/' \
  "${release_dir}/selektron-x86_64-unknown-linux-musl" \
  > "${tampered_release}/selektron-x86_64-unknown-linux-musl"
chmod +x "${tampered_release}/selektron-x86_64-unknown-linux-musl"
(cd "${tampered_release}" && sha256sum selektron-x86_64-unknown-linux-musl > SHA256SUMS.txt)
for variant in noattest tampered; do
  if [ "${variant}" = "noattest" ]; then fixture="${release_dir}"; else fixture="${tampered_release}"; fi
  case_dir="${work}/case-${variant}"; mkdir -p "${case_dir}/tmp"
  : > "${case_dir}/curl.log"; : > "${case_dir}/github_output"; : > "${case_dir}/gh.log"
  rc=0
  env -i PATH="${stub_bin}:/usr/bin:/bin" HOME="${work}" \
    CURL_LOG="${case_dir}/curl.log" GH_LOG="${case_dir}/gh.log" GH_STUB_MODE="fail" \
    FIXTURE_RELEASE_DIR="${fixture}" \
    INPUT_BINARY_PATH="" ACTION_REPOSITORY="sektronium/selektron" \
    ACTION_REF="${sha40}" ACTION_PATH="${action_path}" \
    RUNNER_TEMP="${case_dir}/tmp" GITHUB_OUTPUT="${case_dir}/github_output" \
    bash "${resolver}" > "${case_dir}/stdout" 2> "${case_dir}/stderr" || rc=$?
  if [ "${rc}" -eq 4 ] && ! grep -q '^path=' "${case_dir}/github_output" \
     && grep -q '^attestation verify ' "${case_dir}/gh.log"; then
    pass=$((pass + 1)); echo "PASS attestation-${variant} (exit=4, no path output, verify attempted)"
  else
    fail_count=$((fail_count + 1))
    echo "FAIL attestation-${variant} (exit=${rc})"; sed 's/^/    /' "${case_dir}/stdout" "${case_dir}/stderr"
  fi
done
# (c) gh CLI absent entirely -> fail closed before running anything.
case_dir="${work}/case-nogh"; mkdir -p "${case_dir}/tmp" "${case_dir}/bin"
cp "${stub_bin}/curl" "${case_dir}/bin/curl"
# Minimal PATH without gh: symlink only what the resolver needs.
for tool in awk grep sha256sum chmod mkdir cat; do
  ln -s "$(command -v "${tool}")" "${case_dir}/bin/${tool}"
done
: > "${case_dir}/curl.log"; : > "${case_dir}/github_output"; : > "${case_dir}/gh.log"
rc=0
env -i PATH="${case_dir}/bin:/usr/bin:/bin" HOME="${work}" \
  CURL_LOG="${case_dir}/curl.log" GH_LOG="${case_dir}/gh.log" \
  FIXTURE_RELEASE_DIR="${release_dir}" \
  INPUT_BINARY_PATH="" ACTION_REPOSITORY="sektronium/selektron" \
  ACTION_REF="${sha40}" ACTION_PATH="${action_path}" \
  RUNNER_TEMP="${case_dir}/tmp" GITHUB_OUTPUT="${case_dir}/github_output" \
  bash "${resolver}" > "${case_dir}/stdout" 2> "${case_dir}/stderr" || rc=$?
if [ "${rc}" -eq 4 ] && ! grep -q '^path=' "${case_dir}/github_output"; then
  pass=$((pass + 1)); echo "PASS attestation-nogh (exit=4, no path output)"
else
  fail_count=$((fail_count + 1))
  echo "FAIL attestation-nogh (exit=${rc})"; sed 's/^/    /' "${case_dir}/stdout" "${case_dir}/stderr"
fi

total=$((pass + fail_count))
echo "smoke-action-ref: ${pass}/${total} cases pass"
[ "${fail_count}" -eq 0 ]
