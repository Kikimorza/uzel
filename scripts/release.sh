#!/usr/bin/env bash
# Builds, signs and publishes a release (server + Android app) into the repo's release/ folder.
#   scripts/release.sh 1.0.1 [min-version]
# min-version (default = this version) makes the update mandatory: servers older than it
# stop serving 48 hours after they first see the signed manifest, unless they update.
set -euo pipefail
cd "$(dirname "$0")/.."
VER=${1:?usage: release.sh version [min-version]}; MIN=${2:-$VER}
[ -f .uzel-config ] || { echo "Сначала scripts/init.sh"; exit 1; }
REPO=$(sed -n 1p .uzel-config); SEEDS=$(sed -n 2p .uzel-config)
KEY=${UZEL_RELEASE_KEY:-$HOME/.uzel/release.key}
OUT=$PWD/dist; rm -rf "$OUT"; mkdir -p "$OUT"
sed -i "0,/^version = \".*\"/s//version = \"$VER\"/" server/Cargo.toml
PUB=$(server/target/release/uzel-release pubkey "$KEY" 2>/dev/null || (cd server && cargo build --release -q && cd .. && server/target/release/uzel-release pubkey "$KEY"))

ARGS=()
for T in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
  A=${T%%-*}
  if rustup target list --installed 2>/dev/null | grep -qx "$T"; then
    (cd server && UZEL_PUBKEY=$PUB UZEL_REPO=$REPO cargo build --release --target "$T" --bin uzel-server)
    cp "server/target/$T/release/uzel-server" "$OUT/uzel-server-$A"; ARGS+=("$A=$OUT/uzel-server-$A")
  fi
done
if [ ${#ARGS[@]} -eq 0 ]; then
  echo "ВНИМАНИЕ: musl-цели не установлены (rustup target add x86_64-unknown-linux-musl). Собираю под этот хост;"
  echo "бинарник будет требовать такую же или более новую glibc, чем здесь. Лучше собирать на самой старой поддерживаемой Ubuntu."
  (cd server && UZEL_PUBKEY=$PUB UZEL_REPO=$REPO cargo build --release --bin uzel-server)
  A=$(uname -m); cp server/target/release/uzel-server "$OUT/uzel-server-$A"; ARGS+=("$A=$OUT/uzel-server-$A")
fi
UZEL_SEEDS_URL=$SEEDS scripts/build-apk.sh "$OUT/apk"
cp "$OUT/apk/Uzel.apk" "$OUT/Uzel.apk"
# The APK hash is covered by the signature too (sha256-apk), so it can be verified independently of GitHub.
server/target/release/uzel-release sign "$KEY" "$VER" "$MIN" "$OUT" "${ARGS[@]}" "apk=$OUT/Uzel.apk"
# Release files live in the repo (release/) and are served from raw.githubusercontent.com.
# Trust comes from the signature, not from GitHub.
mkdir -p release && cp "$OUT"/uzel-server-* "$OUT/manifest.txt" "$OUT/manifest.sig" "$OUT/Uzel.apk" release/
git add release server/Cargo.toml
git commit -q -m "Release $VER" -m "Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
git push origin HEAD:main
echo "Выпущено $VER. Серверы обновятся сами в течение часа."
