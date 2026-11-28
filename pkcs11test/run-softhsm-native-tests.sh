#!/bin/bash
# Runs the pkcs11test tests with a native SoftHSM (instead of the xihsm simulation of SoftHSM)
# for the "softhsm" module of src/test/resources/pkcs11.json.
#
# The script
#   1. creates a temporary SoftHSM configuration and token directory (SOFTHSM2_CONF),
#   2. initializes a token with the PIN and SO PIN of the "softhsm" module in pkcs11.json,
#   3. points the "softhsm" module of pkcs11.json to the native SoftHSM library,
#   4. runs the tests of pkcs11test (with the modules it depends on built in the same reactor),
#   5. restores pkcs11.json and deletes the temporary files, also on failure or interruption.
#
# Requirements: SoftHSM 2 (softhsm2-util and libsofthsm2.so), perl, Maven and a JDK.
# Linux: the SoftHSM packages of the distributions work (e.g. 2.6.1 of Debian 12, Ubuntu 24.04).
# macOS: SoftHSM 2.7.0 or later; the Homebrew SoftHSM 2.6.1 aborts at C_Login on macOS 26
# (assertion in boringssl_crypto_digests.m).
#
# Usage: run-softhsm-native-tests.sh [maven options]
#   e.g. run-softhsm-native-tests.sh -o
#        run-softhsm-native-tests.sh -Dtest='test.pkcs11.wrapper.basics.**'
#
# Environment variables (optional):
#   SOFTHSM_LIB   path of libsofthsm2.so, detected if not set
#   SOFTHSM_UTIL  path of softhsm2-util, detected if not set

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CONF_JSON="$SCRIPT_DIR/src/test/resources/pkcs11.json"
SIMULATED_PATH='"path": "xihsm:mem:vendor=softhsm",'
PIN=123456
SO_PIN=123456

# --- locate SoftHSM ---
if [ -z "${SOFTHSM_LIB:-}" ]; then
  candidates=()
  if command -v brew >/dev/null 2>&1 && brew --prefix softhsm >/dev/null 2>&1; then
    candidates+=("$(brew --prefix softhsm)/lib/softhsm/libsofthsm2.so")
  fi
  # Debian, Ubuntu, Alpine: /usr/lib/softhsm; RHEL, Fedora, Rocky: /usr/lib64/pkcs11
  candidates+=(/usr/local/lib/softhsm/libsofthsm2.so /usr/lib/softhsm/libsofthsm2.so
      /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
      /usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so
      /usr/lib64/pkcs11/libsofthsm2.so /usr/lib/pkcs11/libsofthsm2.so)
  for c in "${candidates[@]}"; do
    if [ -f "$c" ]; then
      SOFTHSM_LIB="$c"
      break
    fi
  done
fi

if [ -z "${SOFTHSM_LIB:-}" ] || [ ! -f "$SOFTHSM_LIB" ]; then
  echo "ERROR: libsofthsm2.so not found, set SOFTHSM_LIB" >&2
  exit 1
fi

SOFTHSM_UTIL="${SOFTHSM_UTIL:-$(command -v softhsm2-util || true)}"
if [ -z "$SOFTHSM_UTIL" ]; then
  echo "ERROR: softhsm2-util not found, set SOFTHSM_UTIL" >&2
  exit 1
fi

echo "SoftHSM library: $SOFTHSM_LIB"
echo "SoftHSM version: $("$SOFTHSM_UTIL" --version)"

if ! grep -qF "$SIMULATED_PATH" "$CONF_JSON"; then
  echo "ERROR: $CONF_JSON does not contain the line $SIMULATED_PATH" >&2
  exit 1
fi

# --- temporary SoftHSM configuration, restored and deleted on exit ---
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/softhsm-native-tests.XXXXXX")"
cp "$CONF_JSON" "$WORK_DIR/pkcs11.json.orig"

cleanup() {
  cp "$WORK_DIR/pkcs11.json.orig" "$CONF_JSON"
  rm -rf "$WORK_DIR"
  echo "restored $CONF_JSON and deleted $WORK_DIR"
}
trap cleanup EXIT

mkdir "$WORK_DIR/tokens"
cat > "$WORK_DIR/softhsm2.conf" <<EOF
directories.tokendir = $WORK_DIR/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
EOF
export SOFTHSM2_CONF="$WORK_DIR/softhsm2.conf"

"$SOFTHSM_UTIL" --init-token --slot 0 --label xipki-test --pin "$PIN" --so-pin "$SO_PIN"

# --- point the softhsm module to the native library ---
SOFTHSM_LIB="$SOFTHSM_LIB" SIMULATED_PATH="$SIMULATED_PATH" perl -pi -e \
  's/\Q$ENV{SIMULATED_PATH}\E/"path": "$ENV{SOFTHSM_LIB}",/' "$CONF_JSON"

# --- run the tests ---
cd "$PROJECT_DIR"
set +e
mvn -B test -pl pkcs11test -am "$@"
status=$?
set -e

num_objects=$(find "$WORK_DIR/tokens" -name '*.object' | wc -l | tr -d ' ')
echo "objects in the native SoftHSM token after the tests: $num_objects"
exit $status
