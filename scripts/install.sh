#!/usr/bin/env bash
# Uzel server installer for Ubuntu/Debian (systemd). Safe to re-run.
#   curl -fsSL https://raw.githubusercontent.com/Kikimorza/uzel/main/scripts/install.sh | sudo bash
# Optional: UZEL_HOST=chat.example.com (public address shown in the pairing link)
set -euo pipefail

REPO="Kikimorza/uzel"
PUBKEY="${UZEL_PUBKEY:-607c80a389fb185b75b7502e1dc1b84e6014b2ecd8e666ca72c67cddc0ea0a4d}"   # ed25519 release key (hex). Updates not signed by it are rejected.
PORT=7700
BIN=/usr/local/bin/uzel-server
DATA=/var/lib/uzel

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mОшибка:\033[0m %s\n' "$*" >&2; exit 1; }

verify_manifest() { # manifest sig pubkey-hex
  local spki pem
  spki="302a300506032b6570032100$3"
  pem=$(mktemp)
  { echo "-----BEGIN PUBLIC KEY-----"; printf "$(echo "$spki" | sed 's/../\\x&/g')" | base64; echo "-----END PUBLIC KEY-----"; } > "$pem"
  openssl pkeyutl -verify -pubin -inkey "$pem" -rawin -in "$1" -sigfile "$2" >/dev/null 2>&1
  local rc=$?; rm -f "$pem"; return $rc
}

main() {
  [ "$(id -u)" = 0 ] || die "запустите через sudo"
  case "$REPO${PUBKEY}" in *__*) die "скрипт не настроен: запустите scripts/init.sh в своём форке";; esac
  command -v systemctl >/dev/null || die "нужен systemd (Ubuntu/Debian)"
  case "$(uname -m)" in x86_64) ARCH=x86_64;; aarch64|arm64) ARCH=aarch64;; *) die "архитектура $(uname -m) не поддерживается";; esac

  say "Устанавливаю зависимости"
  export DEBIAN_FRONTEND=noninteractive
  if ! command -v curl >/dev/null || ! command -v openssl >/dev/null; then
    apt-get update -qq && apt-get install -y -qq curl openssl ca-certificates >/dev/null
  fi

  say "Ключ релизов (сверьте с опубликованным вне GitHub): $(printf %s "$PUBKEY" | sha256sum | cut -c1-16)"
  say "Скачиваю и проверяю подпись релиза"
  local base="https://raw.githubusercontent.com/$REPO/main/release" tmp
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --proto '=https' --tlsv1.2 "$base/manifest.txt" -o "$tmp/manifest.txt"
  curl -fsSL --proto '=https' --tlsv1.2 "$base/manifest.sig" -o "$tmp/manifest.sig"
  verify_manifest "$tmp/manifest.txt" "$tmp/manifest.sig" "$PUBKEY" || die "ПОДПИСЬ РЕЛИЗА НЕВЕРНА — установка остановлена"
  grep -qx 'product=uzel-server' "$tmp/manifest.txt" || die "манифест от другого продукта"
  local want ver
  want=$(sed -n "s/^sha256-$ARCH=//p" "$tmp/manifest.txt"); ver=$(sed -n 's/^version=//p' "$tmp/manifest.txt")
  [ -n "$want" ] || die "в релизе нет сборки для $ARCH"
  curl -fsSL --proto '=https' --tlsv1.2 --max-filesize 67108864 "$base/uzel-server-$ARCH" -o "$tmp/uzel-server"
  [ "$(sha256sum "$tmp/uzel-server" | cut -d' ' -f1)" = "$want" ] || die "контрольная сумма не совпала"
  chmod 755 "$tmp/uzel-server"
  [ "$("$tmp/uzel-server" --version)" = "$ver" ] || die "бинарник не запускается: нужна Ubuntu 24.04+ (glibc 2.39+) на x86_64"

  say "Настраиваю систему"
  id uzel >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin uzel
  install -d -o uzel -g uzel -m 700 "$DATA"
  install -d -o root -g root -m 755 /etc/uzel   # root-owned state: required version, the server cannot edit it
  install -o root -g root -m 755 "$tmp/uzel-server" "$BIN"   # root-owned: the server itself cannot rewrite its own code

  cat > /etc/systemd/system/uzel.service <<EOF
[Unit]
Description=Uzel messenger relay
After=network-online.target
Wants=network-online.target

[Service]
User=uzel
ExecStart=$BIN run --data $DATA --listen 0.0.0.0:$PORT
Restart=always
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=true
CapabilityBoundingSet=
RestrictSUIDSGID=true
UMask=0077
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=$DATA
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/uzel-update.service <<EOF
[Unit]
Description=Uzel signed self-update
After=network-online.target

[Service]
Type=oneshot
ExecStart=$BIN update --data $DATA --listen 0.0.0.0:$PORT
EOF
  cat > /etc/systemd/system/uzel-update.timer <<EOF
[Unit]
Description=Uzel update check (mandatory)

[Timer]
OnBootSec=3min
OnUnitActiveSec=1h
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
EOF
  cat > /usr/local/bin/uzel-pair <<EOF
#!/bin/sh
# Prints the link that connects your phone to this server as its owner.
H="\${1:-\${UZEL_HOST:-\$(curl -fsS -m 5 https://api.ipify.org 2>/dev/null || hostname -I | cut -d' ' -f1)}}"
exec sudo -u uzel $BIN pair "\$H" --data $DATA --listen 0.0.0.0:$PORT
EOF
  chmod 755 /usr/local/bin/uzel-pair

  if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
    ufw allow "$PORT/tcp" >/dev/null; ufw allow 7701/udp >/dev/null
  fi

  systemctl daemon-reload
  systemctl enable --now uzel.service uzel-update.timer >/dev/null 2>&1
  systemctl restart uzel.service
  for _ in 1 2 3 4 5 6 7 8 9 10; do "$BIN" health --data "$DATA" --listen "0.0.0.0:$PORT" 2>/dev/null && break; sleep 1; done
  "$BIN" health --data "$DATA" --listen "0.0.0.0:$PORT" 2>/dev/null || die "сервер не запустился: journalctl -u uzel -e"

  say "Готово: Uzel $ver работает, обновляется сам каждый час"
  echo
  echo "Вставьте эту ссылку в приложении (Настройки → Добавить сервер), чтобы стать владельцем:"
  echo
  UZEL_HOST="${UZEL_HOST:-}" /usr/local/bin/uzel-pair
  echo
  echo "Ссылка секретна (даёт права владельца). Показать снова: sudo uzel-pair"
  echo "Не забудьте открыть порт $PORT/tcp у хостинг-провайдера."
}

[ "${UZEL_SOURCE_ONLY:-}" = 1 ] || main "$@"
