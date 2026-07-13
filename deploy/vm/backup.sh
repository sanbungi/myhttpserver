#!/bin/sh
set -eu

if [ -r /etc/default/myhttpserver-dokuwiki ]; then
    . /etc/default/myhttpserver-dokuwiki
fi

data_dir="${DATA_DIR:-/var/lib/myhttpserver/dokuwiki}"
backup_dir="${BACKUP_DIR:-/var/backups/myhttpserver-dokuwiki}"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
archive="$backup_dir/dokuwiki-$timestamp.tar.gz"

if [ ! -d "$data_dir" ]; then
    echo "Data directory does not exist: $data_dir" >&2
    exit 1
fi

mkdir -p "$backup_dir"
tar -C "$data_dir" -czf "$archive" .
echo "$archive"
