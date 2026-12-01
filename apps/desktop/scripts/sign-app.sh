#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd)"
APP="${1:-$ROOT/target/release/bundle/macos/Securitai.app}"

if [ ! -x "$APP/Contents/MacOS/securitai-desktop" ] || [ ! -x "$APP/Contents/MacOS/securitai" ]; then
    echo "complete Securitai app bundle not found: $APP" >&2
    exit 1
fi

# Tauri leaves the executables linker-signed, but an app bundle must be signed
# after its Info.plist, resources and sidecar are all in place. Otherwise
# codesign --verify reports that the signature expects resources it cannot find.
rm -rf "$APP/Contents/_CodeSignature"
codesign --force --deep --sign - --timestamp=none "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

echo "ad-hoc signed and verified: $APP"
