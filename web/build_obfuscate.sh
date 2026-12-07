#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$DIR")"

echo "=========================================================="
echo "🛡️  TernaryMessanger (TM) Client Obfuscation & Hardening"
echo "=========================================================="

# 1. Strip WebAssembly Binary
echo "[1/5] Stripping WebAssembly binary (debug symbols & custom sections)..."
if command -v wasm-strip >/dev/null 2>&1; then
    wasm-strip "$DIR/ternaryshield.wasm"
    echo "      -> ternaryshield.wasm stripped successfully ($(wc -c < "$DIR/ternaryshield.wasm") bytes)"
else
    echo "      -> wasm-strip not found, skipping."
fi

# 2. Obfuscate tm_crypto.js
echo "[2/5] Obfuscating tm_crypto.js (Hex identifiers, Base64 String Arrays, Control Flow Flattening)..."
javascript-obfuscator "$ROOT_DIR/web_src/tm_crypto.js" --output "$DIR/tm_crypto.js" \
  --compact true \
  --control-flow-flattening true \
  --control-flow-flattening-threshold 0.75 \
  --string-array true \
  --string-array-encoding 'base64' \
  --string-array-threshold 0.8 \
  --identifier-names-generator 'hexadecimal' \
  --rename-globals false \
  --transform-object-keys false

# 3. Obfuscate app.js
echo "[3/5] Obfuscating app.js (Hex identifiers, Base64 String Arrays, Control Flow Flattening)..."
javascript-obfuscator "$ROOT_DIR/web_src/app.js" --output "$DIR/app.js" \
  --compact true \
  --control-flow-flattening true \
  --control-flow-flattening-threshold 0.75 \
  --string-array true \
  --string-array-encoding 'base64' \
  --string-array-threshold 0.8 \
  --identifier-names-generator 'hexadecimal' \
  --rename-globals false \
  --transform-object-keys false

# 4. Obfuscate admin.js
echo "[4/5] Obfuscating admin.js..."
javascript-obfuscator "$ROOT_DIR/web_src/admin.js" --output "$DIR/admin.js" \
  --compact true \
  --control-flow-flattening true \
  --control-flow-flattening-threshold 0.75 \
  --string-array true \
  --string-array-encoding 'base64' \
  --string-array-threshold 0.8 \
  --identifier-names-generator 'hexadecimal' \
  --rename-globals false \
  --transform-object-keys false

# Verify JS syntax
echo "[5/5] Verifying syntax of obfuscated files..."
node -c "$DIR/tm_crypto.js"
node -c "$DIR/app.js"
node -c "$DIR/admin.js"

# Sync to Android Assets
echo "Syncing obfuscated assets to Android app..."
mkdir -p "$ROOT_DIR/mobile/android/app/src/main/assets"
cp "$DIR/index.html" "$DIR/styles.css" "$DIR/app.js" "$DIR/tm_crypto.js" "$DIR/ternaryshield.wasm" "$DIR/admin.html" "$DIR/admin.js" "$ROOT_DIR/mobile/android/app/src/main/assets/"

# Repack Android ZIP
echo "Repacking TernaryMessanger-Android.zip..."
cd "$ROOT_DIR"
zip -r "$DIR/TernaryMessanger-Android.zip" mobile/android/ >/dev/null

echo "=========================================================="
echo "✅ All client assets successfully obfuscated and hardened!"
echo "=========================================================="
