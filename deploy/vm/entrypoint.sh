#!/bin/sh
set -eu

storage="${DOKUWIKI_STORAGE:-/var/lib/dokuwiki}"
domain="${DOMAIN:-myhttp.nanora.work}"
dist=/opt/dokuwiki-dist
webroot=/var/www/html

case "$domain" in
    ''|*[!A-Za-z0-9.-]*) echo "Invalid DOMAIN: $domain" >&2; exit 1 ;;
esac

sed "s/__DOMAIN__/$domain/g" \
    /etc/myhttpserver/dokuwiki.hcl.template \
    > /etc/myhttpserver/dokuwiki.hcl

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
