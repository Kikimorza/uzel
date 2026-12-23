#!/usr/bin/env bash
# Builds a signed Uzel.apk with plain Ubuntu packages (no Gradle, no network).
#   apt install openjdk-17-jdk-headless aapt apksigner zipalign dalvik-exchange \
#               android-sdk-platform-23 libbcprov-java libandroid-json-org-java
# Env: UZEL_SEEDS_URL  https URL of the bootstrap server list (optional)
#      UZEL_KEYSTORE   signing keystore (default ~/.uzel/apk.keystore, created on first run)
set -euo pipefail
cd "$(dirname "$0")/../android"
JAR=/usr/lib/android-sdk/platforms/android-23/android.jar
BC=/usr/share/java/bcprov.jar
KS=${UZEL_KEYSTORE:-$HOME/.uzel/apk.keystore}
OUT=${1:-build}
rm -rf "$OUT"; mkdir -p "$OUT"/{gen,classes,dex}

if [ ! -f "$KS" ]; then
  mkdir -p "$(dirname "$KS")"
  PW=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
  keytool -genkeypair -keystore "$KS" -alias uzel -keyalg EC -groupname secp256r1 -validity 36500 \
    -storepass "$PW" -keypass "$PW" -dname "CN=Uzel" >/dev/null 2>&1
  echo "$PW" > "$KS.pass"; chmod 600 "$KS" "$KS.pass"
  echo "Создан ключ подписи APK: $KS (храните копию! без него приложение не обновить)"
fi
PW=$(cat "$KS.pass")

mkdir -p "$OUT/gen/app/uzel"
cat > "$OUT/gen/app/uzel/BuildConfig.java" <<EOF
package app.uzel;
final class BuildConfig { static final String SEEDS = "${UZEL_SEEDS_URL:-}"; }
EOF

aapt package -f -m -J "$OUT/gen" -M AndroidManifest.xml -S res -I "$JAR" -F "$OUT/base.apk" --min-sdk-version 23 --target-sdk-version 25
mapfile -t SRC < <(find src "$OUT/gen" -name '*.java')
javac -nowarn -source 8 -target 8 -bootclasspath "$JAR:$BC" -d "$OUT/classes" "${SRC[@]}" 2>"$OUT/javac.log" || { grep -v Picked "$OUT/javac.log"; echo "СБОРКА НЕ УДАЛАСЬ"; exit 1; }
dalvik-exchange --dex --min-sdk-version=23 --output="$OUT/classes.dex" "$OUT/classes" "$BC" 2>"$OUT/dx.log" || { cat "$OUT/dx.log"; exit 1; }
[ -s "$OUT/classes.dex" ] || { echo "dex пуст"; exit 1; }
( cd "$OUT" && aapt add base.apk classes.dex >/dev/null )
zipalign -f 4 "$OUT/base.apk" "$OUT/aligned.apk"
apksigner sign --ks "$KS" --ks-pass "pass:$PW" --ks-key-alias uzel --out "$OUT/Uzel.apk" "$OUT/aligned.apk"
apksigner verify --print-certs "$OUT/Uzel.apk" | head -3
ls -la "$OUT/Uzel.apk"
