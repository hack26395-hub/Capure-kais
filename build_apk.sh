#!/bin/bash
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK=/usr/lib/android-sdk
BT=$SDK/build-tools/35.0.0
AJ=$SDK/platforms/android-35/android.jar
LIB="$ROOT/../build_libs"
OUT="$ROOT/build_manual"
rm -rf "$OUT"
mkdir -p "$OUT/classes" "$OUT/dex"

echo "== aapt2 link =="
"$BT/aapt2" link \
  -I "$AJ" \
  --manifest "$ROOT/app/src/main/AndroidManifest.xml" \
  --min-sdk-version 26 --target-sdk-version 34 \
  -o "$OUT/base.apk"

echo "== javac =="
CP="$AJ:$LIB/shizuku_api/classes.jar:$LIB/shizuku_provider/classes.jar:$LIB/shizuku_aidl/classes.jar:$LIB/shizuku_shared/classes.jar:$LIB/bcprov.jar:$LIB/bcpkix.jar"
javac -nowarn -source 8 -target 8 -cp "$CP" \
  -d "$OUT/classes" $(find "$ROOT/app/src/main/java" -name '*.java')

echo "== d8 =="
"$BT/d8" --lib "$AJ" --min-api 26 --output "$OUT/dex" \
  $(find "$OUT/classes" -name '*.class') \
  "$LIB/shizuku_api/classes.jar" \
  "$LIB/shizuku_provider/classes.jar" \
  "$LIB/shizuku_aidl/classes.jar" \
  "$LIB/shizuku_shared/classes.jar" \
  "$LIB/bcprov.jar" \
  "$LIB/bcpkix.jar"

cp "$OUT/base.apk" "$OUT/unsigned.apk"
cd "$OUT/dex" && zip -q -j "$OUT/unsigned.apk" classes*.dex
cd "$OUT"

echo "== zipalign =="
"$BT/zipalign" -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

if [ ! -f "$ROOT/debug.keystore" ]; then
  keytool -genkeypair -v -keystore "$ROOT/debug.keystore" -storepass android -keypass android \
    -alias zaka -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Zaka, O=Zaka, C=US" >/dev/null 2>&1
fi

echo "== apksigner =="
"$BT/apksigner" sign --ks "$ROOT/debug.keystore" --ks-pass pass:android --key-pass pass:android \
  --out "$OUT/ShizukuMitmFF-debug.apk" "$OUT/aligned.apk"

"$BT/apksigner" verify --print-certs "$OUT/ShizukuMitmFF-debug.apk" | head -5
ls -la "$OUT/ShizukuMitmFF-debug.apk"
