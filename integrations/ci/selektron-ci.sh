#!/bin/sh
# selektron generic CI runner (POSIX sh). No bashisms; tested with `sh -n`.
#
# Required (exactly one transport):
#   SELEKTRON_SERVER_COMMAND  e.g. './my-mcp-server' or 'npx -y @scope/server'
#                             (whitespace-split into argv tokens here and
#                             passed unquoted; server args containing spaces
#                             or quotes are NOT supported via this variable
#                             — use a wrapper script. Verified 2026-12-12:
#                             the CLI's quoted one-string form re-quotes
#                             the value and tries to spawn it as one path.)
#   SELEKTRON_SERVER_URL      e.g. 'http://127.0.0.1:8080/mcp'
# Optional:
#   SELEKTRON_BIN             preinstalled binary (skips download)
#   SELEKTRON_VERSION         release tag without 'v' (default: 0.1.1)
#   SELEKTRON_REPO            GitHub repo (default: sektronium/selektron)
#   SELEKTRON_POLICY          default: policy.json
#   SELEKTRON_MANIFEST        default: manifest.json
#   SELEKTRON_OUT             default: selektron-out
#   SELEKTRON_FAIL_ON         error|high|medium|low|never (default: high)
#   SELEKTRON_SEND_PROBES     1 = send ALLOWed probes for real (side effects).
#                             Default 0 = dry-run, zero probe calls sent.
#   SELEKTRON_HEADER_ENV      space-separated env var NAMES holding headers
#   SELEKTRON_EMIT_CODEQUALITY 1 = also write gl-code-quality-report.json
#   SELEKTRON_EMIT_JUNIT       1 = also write junit.xml (native --junit
#                             when the binary supports it, else converter)
#   SELEKTRON_CONVERTER_DIR   dir with sarif_to_*.py (default: script dir)
#
# Exit code is the CLI's: 0 ok, 1 findings, 2 drift, 3 transport, 4 config.
# Conversion needs python3 (stdlib only); SARIF + exit code need only
# sh + curl + sha256sum. Download path is Linux x86_64 musl only (the only
# release asset); other platforms must set SELEKTRON_BIN.
set -u

fail_config() { echo "selektron-ci: $1" >&2; exit 4; }

OUT=${SELEKTRON_OUT:-selektron-out}
POLICY=${SELEKTRON_POLICY:-policy.json}
MANIFEST=${SELEKTRON_MANIFEST:-manifest.json}
FAIL_ON=${SELEKTRON_FAIL_ON:-high}
VERSION=${SELEKTRON_VERSION:-0.1.1}
REPO=${SELEKTRON_REPO:-sektronium/selektron}

if [ -n "${SELEKTRON_SERVER_COMMAND:-}" ] && [ -n "${SELEKTRON_SERVER_URL:-}" ]; then
  fail_config "set exactly one of SELEKTRON_SERVER_COMMAND / SELEKTRON_SERVER_URL"
fi
if [ -z "${SELEKTRON_SERVER_COMMAND:-}" ] && [ -z "${SELEKTRON_SERVER_URL:-}" ]; then
  fail_config "set SELEKTRON_SERVER_COMMAND or SELEKTRON_SERVER_URL"
fi

BIN=${SELEKTRON_BIN:-}
if [ -z "$BIN" ]; then
  [ "$(uname -s)" = "Linux" ] || fail_config "download path is Linux-only; set SELEKTRON_BIN"
  case "$(uname -m)" in
    x86_64|amd64) ;;
    *) fail_config "download path is x86_64-only; set SELEKTRON_BIN" ;;
  esac
  command -v curl >/dev/null 2>&1 || fail_config "curl not found; set SELEKTRON_BIN"
  command -v sha256sum >/dev/null 2>&1 || fail_config "sha256sum not found; set SELEKTRON_BIN"
  BIN_DIR=$(mktemp -d) || fail_config "mktemp failed"
  ASSET=selektron-x86_64-unknown-linux-musl
  BASE="https://github.com/${REPO}/releases/download/v${VERSION}"
  curl -fsSL -o "${BIN_DIR}/${ASSET}" "${BASE}/${ASSET}" \
    || fail_config "download failed: ${BASE}/${ASSET} (is v${VERSION} published?)"
  curl -fsSL -o "${BIN_DIR}/SHA256SUMS.txt" "${BASE}/SHA256SUMS.txt" \
    || fail_config "download failed: ${BASE}/SHA256SUMS.txt"
  (cd "$BIN_DIR" && grep -F " ${ASSET}" SHA256SUMS.txt | sha256sum -c - >/dev/null) \
    || fail_config "SHA-256 verification failed for ${ASSET}"
  chmod +x "${BIN_DIR}/${ASSET}"
  BIN="${BIN_DIR}/${ASSET}"
fi
[ -x "$BIN" ] || fail_config "SELEKTRON_BIN '$BIN' is not executable"

mkdir -p "$OUT" || fail_config "cannot create $OUT"

# Build argv without eval: positional parameters only. Selektron's
# own flags go FIRST and --server-command LAST: strict parsing
# rejects an own flag after unquoted server tokens (D3).
set -- audit --policy "$POLICY" --manifest "$MANIFEST" --out "$OUT" --fail-on "$FAIL_ON"
for name in ${SELEKTRON_HEADER_ENV:-}; do
  set -- "$@" --header-env "$name"
done
NATIVE_JUNIT=0
if [ "${SELEKTRON_EMIT_JUNIT:-0}" = "1" ] \
   && "$BIN" audit --help 2>/dev/null | grep -q -- '--junit'; then
  NATIVE_JUNIT=1
  set -- "$@" --junit "${OUT}/junit.xml"
fi
if [ "${SELEKTRON_SEND_PROBES:-0}" = "1" ]; then
  echo "selektron-ci: WARNING --send-probes: real tool calls will be sent" >&2
  set -- "$@" --send-probes
else
  set -- "$@" --dry-run
fi
# Server selector LAST (strict parsing, D3).
if [ -n "${SELEKTRON_SERVER_COMMAND:-}" ]; then
  set -f
  # shellcheck disable=SC2086 # intentional whitespace splitting, glob off
  set -- "$@" --server-command $SELEKTRON_SERVER_COMMAND
  set +f
else
  set -- "$@" --server-url "$SELEKTRON_SERVER_URL"
fi

"$BIN" "$@"
RC=$?

CONVERTER_DIR=${SELEKTRON_CONVERTER_DIR:-$(dirname "$0")}
convert() {
  # $1 = script, $2 = output, extra args follow
  script=$1; output=$2; shift 2
  if ! command -v python3 >/dev/null 2>&1; then
    echo "selektron-ci: python3 not found; cannot write $output" >&2
    return 1
  fi
  python3 "${CONVERTER_DIR}/${script}" "${OUT}/results.sarif" "$output" "$@"
}
CONVERT_RC=0
if [ "${SELEKTRON_EMIT_CODEQUALITY:-0}" = "1" ] && [ -f "${OUT}/results.sarif" ]; then
  convert sarif_to_codequality.py "${OUT}/gl-code-quality-report.json" || CONVERT_RC=1
fi
if [ "${SELEKTRON_EMIT_JUNIT:-0}" = "1" ] && [ "$NATIVE_JUNIT" -eq 0 ] \
   && [ -f "${OUT}/results.sarif" ]; then
  convert sarif_to_junit.py "${OUT}/junit.xml" --exit-code "$RC" || CONVERT_RC=1
fi

# The audit verdict wins; a conversion failure only fails a green audit.
if [ "$RC" -eq 0 ] && [ "$CONVERT_RC" -ne 0 ]; then
  exit 4
fi
exit "$RC"
