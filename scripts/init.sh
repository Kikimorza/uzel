#!/usr/bin/env bash
# One-time setup of your fork: creates the offline release key and patches install.sh.
#   scripts/init.sh GITHUBUSER/uzel [https://raw.githubusercontent.com/GITHUBUSER/uzel/main/servers.txt]
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=${1:?usage: init.sh user/repo [seeds-url]}
SEEDS=${2:-https://raw.githubusercontent.com/$REPO/main/servers.txt}
KEY=${UZEL_RELEASE_KEY:-$HOME/.uzel/release.key}
[ -f server/target/release/uzel-release ] || (cd server && cargo build --release)
mkdir -p "$(dirname "$KEY")"
if [ -f "$KEY" ]; then PUB=$(server/target/release/uzel-release pubkey "$KEY"); echo "Ключ уже есть: $KEY"
else PUB=$(server/target/release/uzel-release keygen "$KEY"); echo "Создан ключ релизов: $KEY"; fi
sed -i "s|^REPO=\".*\"|REPO=\"$REPO\"|; s|^PUBKEY=\".*\"|PUBKEY=\"${UZEL_PUBKEY:-$PUB}\"|; s|__REPO__|$REPO|g" scripts/install.sh
printf '%s\n%s\n' "$REPO" "$SEEDS" > .uzel-config
[ -f servers.txt ] || printf '# host:port#sha256-отпечаток сертификата, по строке на сервер (добавляйте через pull request)\n' > servers.txt
cat <<EOT

Публичный ключ релизов: $PUB
ВАЖНО: $KEY — секретный ключ. Держите его офлайн (флешка/менеджер паролей) и НИКОГДА не кладите на GitHub
и в GitHub Actions: именно он не даёт взломщику вашего репозитория разослать серверам вредоносное обновление.

Дальше:  git add -A && git commit -m init && git push
         scripts/release.sh 1.0.0
Команда установки для пользователей:
  curl -fsSL https://raw.githubusercontent.com/$REPO/main/scripts/install.sh | sudo bash
EOT
