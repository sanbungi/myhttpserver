#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: make install" >&2
    exit 1
fi

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
repo_root="$(CDPATH= cd -- "$script_dir/../.." && pwd)"
domain="${DOMAIN:-myhttp.nanora.work}"
https_port="${HTTPS_PORT:-8000}"
letsencrypt_email="${LETSENCRYPT_EMAIL:-}"
bind_address="${BIND_ADDRESS:-0.0.0.0}"
data_dir="${DATA_DIR:-/var/lib/myhttpserver/dokuwiki}"
backup_dir="${BACKUP_DIR:-/var/backups/myhttpserver-dokuwiki}"

case "$domain" in
    ''|*[!A-Za-z0-9.-]*) echo "Invalid DOMAIN: $domain" >&2; exit 1 ;;
esac
case "$https_port" in
    ''|*[!0-9]*) echo "HTTPS_PORT must be numeric" >&2; exit 1 ;;
esac
if [ -z "$letsencrypt_email" ]; then
    echo "LETSENCRYPT_EMAIL is required: make install LETSENCRYPT_EMAIL=admin@example.com" >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
    if ! command -v apt-get >/dev/null 2>&1; then
        echo "Docker is required. Automatic installation supports Debian/Ubuntu only." >&2
        exit 1
    fi
    apt-get update
    apt-get install -y docker.io ca-certificates curl certbot
fi

if ! command -v certbot >/dev/null 2>&1; then
    apt-get update
    apt-get install -y certbot ca-certificates curl
fi
if ! command -v curl >/dev/null 2>&1; then
    apt-get update
    apt-get install -y curl ca-certificates
fi

systemctl enable --now docker.service
mkdir -p "$data_dir" "$backup_dir" /etc/default /usr/local/libexec
chmod 0750 "$data_dir" "$backup_dir"

if [ ! -s "/etc/letsencrypt/live/$domain/fullchain.pem" ]; then
    certbot certonly \
        --standalone \
        --preferred-challenges http \
        --non-interactive \
        --agree-tos \
        --email "$letsencrypt_email" \
        --domain "$domain"
fi

docker build \
    --file "$repo_root/deploy/vm/Dockerfile" \
    --tag myhttpserver-dokuwiki:current \
    "$repo_root"

install -m 0644 "$script_dir/myhttpserver-dokuwiki.service" /etc/systemd/system/myhttpserver-dokuwiki.service
install -m 0755 "$script_dir/run.sh" /usr/local/libexec/myhttpserver-dokuwiki-run
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
install -m 0755 "$script_dir/renew-hook.sh" /etc/letsencrypt/renewal-hooks/deploy/restart-myhttpserver-dokuwiki

config_file=/etc/default/myhttpserver-dokuwiki
{
    echo "DOMAIN=$domain"
    echo "HTTPS_PORT=$https_port"
    echo "BIND_ADDRESS=$bind_address"
    echo "DATA_DIR=$data_dir"
    echo "BACKUP_DIR=$backup_dir"
} > "$config_file"
chmod 0644 "$config_file"

systemctl daemon-reload
systemctl enable --now myhttpserver-dokuwiki.service
systemctl enable --now certbot.timer 2>/dev/null || true

health_host="$bind_address"
if [ "$health_host" = "0.0.0.0" ]; then
    health_host=127.0.0.1
fi
attempt=0
until curl --fail --silent --output /dev/null \
    --resolve "$domain:$https_port:$health_host" \
    "https://$domain:$https_port/"; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 30 ]; then
        systemctl status --no-pager myhttpserver-dokuwiki.service || true
        echo "Health check failed" >&2
        exit 1
    fi
    sleep 1
done

echo "Installed: https://$domain:$https_port/install.php"
