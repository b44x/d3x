#!/usr/bin/env bash
# Build both LeakyVault versions without Gradle: javac -> d8 -> aapt2 -> zipalign -> apksigner.
#
#   ANDROID_JAR=/path/to/platforms/android-35/android.jar \
#   BUILD_TOOLS=/path/to/build-tools/35.0.1 ./build.sh
#
# Output: dist/leakyvault-1.0.apk and dist/leakyvault-1.1.apk, signed with a throwaway key.
set -euo pipefail

cd "$(dirname "$0")"

: "${ANDROID_JAR:?set ANDROID_JAR to platforms/android-XX/android.jar}"
: "${BUILD_TOOLS:?set BUILD_TOOLS to build-tools/XX.Y.Z}"

out=build
rm -rf "$out" && mkdir -p "$out" dist

# Throwaway signing key, regenerated on every build; the APKs are demo material only.
keytool -genkeypair -keystore "$out/demo.jks" -storepass d3xdemo -keypass d3xdemo -alias demo \
  -keyalg RSA -keysize 2048 -validity 3650 -dname "CN=LeakyVault demo, O=d3x" >/dev/null 2>&1

for version in 1.0 1.1; do
  work="$out/$version"
  mkdir -p "$work/classes" "$work/dex"
  find src/common "src/v$version" -name '*.java' > "$work/sources.txt"
  javac -nowarn -Xlint:-options --release 11 -classpath "$ANDROID_JAR" -d "$work/classes" @"$work/sources.txt"
  "$BUILD_TOOLS/d8" --release --min-api 23 --lib "$ANDROID_JAR" --output "$work/dex" \
    $(find "$work/classes" -name '*.class')
  "$BUILD_TOOLS/aapt2" link -I "$ANDROID_JAR" --manifest "AndroidManifest-$version.xml" -o "$work/unsigned.apk"
  (cd "$work/dex" && zip -q -X ../unsigned.apk classes.dex)
  "$BUILD_TOOLS/zipalign" -f -p 4 "$work/unsigned.apk" "$work/aligned.apk"
  "$BUILD_TOOLS/apksigner" sign --v4-signing-enabled false --ks "$out/demo.jks" --ks-pass pass:d3xdemo --key-pass pass:d3xdemo \
    --out "dist/leakyvault-$version.apk" "$work/aligned.apk"
  echo "built dist/leakyvault-$version.apk ($(wc -c < "dist/leakyvault-$version.apk") bytes)"
done
rm -rf "$out"
