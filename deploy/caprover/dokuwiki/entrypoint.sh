#!/bin/sh
set -eu

storage="${DOKUWIKI_STORAGE:-/var/lib/dokuwiki}"
dist=/opt/dokuwiki-dist
webroot=/var/www/html

mkdir -p "$storage" "$webroot"

for path in conf data lib/plugins lib/tpl; do
    source_path="$dist/$path"
    storage_path="$storage/$path"
    target_path="$webroot/$path"

    mkdir -p "$(dirname "$storage_path")" "$(dirname "$target_path")"
    if [ ! -e "$storage_path" ]; then
        cp -a "$source_path" "$storage_path"
    fi
done

cp -a "$dist/." "$webroot/"
for path in conf data lib/plugins lib/tpl; do
    rm -rf "$webroot/$path"
    ln -s "$storage/$path" "$webroot/$path"
done

chown -R www-data:www-data "$storage"

exec "$@"
