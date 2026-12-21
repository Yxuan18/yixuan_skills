#!/bin/sh
# PreToolUse guard launcher. Uses the prebuilt native binary when present and
# falls back to the Python reference implementation. Kept minimal (POSIX sh,
# one uname call) because this runs before every hooked tool call.
SELF_DIR=${0%/*}
[ "$SELF_DIR" = "$0" ] && SELF_DIR=.
ROOT=${SELF_DIR%/*}

if [ "${VUL_FORCE_PYTHON:-0}" != "1" ] && [ "${VUL_DISABLE_NATIVE:-0}" != "1" ]; then
  if [ -n "${VUL_NATIVE_BIN:-}" ] && [ -x "$VUL_NATIVE_BIN" ]; then
    exec "$VUL_NATIVE_BIN" guard
  fi
  TARGETS=""
  case "$(uname -sm)" in
    "Darwin arm64") TARGETS="aarch64-apple-darwin" ;;
    "Darwin x86_64") TARGETS="x86_64-apple-darwin" ;;
    "Linux x86_64") TARGETS="x86_64-unknown-linux-musl x86_64-unknown-linux-gnu" ;;
    "Linux aarch64") TARGETS="aarch64-unknown-linux-musl aarch64-unknown-linux-gnu" ;;
  esac
  for TARGET in $TARGETS; do
    if [ -x "$ROOT/bin/vul-native-$TARGET" ]; then
      exec "$ROOT/bin/vul-native-$TARGET" guard
    fi
  done
fi
exec python3 "$ROOT/hooks/guard-bash.py"
