#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: make update" >&2
    exit 1
fi

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
repo_root="$(CDPATH= cd -- "$script_dir/../.." && pwd)"
if [ -r /etc/default/myhttpserver-dokuwiki ]; then
    . /etc/default/myhttpserver-dokuwiki
fi
data_dir="${DATA_DIR:-/var/lib/myhttpserver/dokuwiki}"
backup_dir="${BACKUP_DIR:-/var/backups/myhttpserver-dokuwiki}"

run_git() {
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        sudo -u "$SUDO_USER" git -C "$repo_root" "$@"
    else
        git -C "$repo_root" "$@"
    fi
}

if [ "${SKIP_GIT_PULL:-0}" != 1 ]; then
    if [ -n "$(run_git status --porcelain)" ]; then
        echo "Working tree has uncommitted changes; update aborted" >&2
        exit 1
    fi
    run_git pull --ff-only
fi

DATA_DIR="$data_dir" BACKUP_DIR="$backup_dir" "$script_dir/backup.sh"

if docker image inspect myhttpserver-dokuwiki:current >/dev/null 2>&1; then
    docker tag myhttpserver-dokuwiki:current myhttpserver-dokuwiki:rollback
fi

if ! docker build \
    --file "$repo_root/deploy/vm/Dockerfile" \
    --tag myhttpserver-dokuwiki:current \
    "$repo_root"; then
    docker tag myhttpserver-dokuwiki:rollback myhttpserver-dokuwiki:current 2>/dev/null || true
    exit 1
fi

install -m 0644 "$script_dir/myhttpserver-dokuwiki.service" /etc/systemd/system/myhttpserver-dokuwiki.service
install -m 0755 "$script_dir/run.sh" /usr/local/libexec/myhttpserver-dokuwiki-run
install -m 0755 "$script_dir/renew-hook.sh" /etc/letsencrypt/renewal-hooks/deploy/restart-myhttpserver-dokuwiki
systemctl daemon-reload
systemctl restart myhttpserver-dokuwiki.service
. /etc/default/myhttpserver-dokuwiki

health_host="${BIND_ADDRESS:-0.0.0.0}"
if [ "$health_host" = "0.0.0.0" ]; then
    health_host=127.0.0.1
fi
attempt=0
until curl --fail --silent --output /dev/null \
    --resolve "${DOMAIN}:${HTTPS_PORT}:$health_host" \
    "https://${DOMAIN}:${HTTPS_PORT}/"; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 30 ]; then
        echo "Health check failed; rolling back" >&2
        docker tag myhttpserver-dokuwiki:rollback myhttpserver-dokuwiki:current
        systemctl restart myhttpserver-dokuwiki.service
        exit 1
    fi
    sleep 1
done

echo "Update completed"
