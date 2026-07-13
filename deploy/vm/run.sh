#!/bin/sh
set -eu

if [ -r /etc/default/myhttpserver-dokuwiki ]; then
    . /etc/default/myhttpserver-dokuwiki
fi

domain="${DOMAIN:-myhttp.nanora.work}"
https_port="${HTTPS_PORT:-8000}"
bind_address="${BIND_ADDRESS:-0.0.0.0}"
data_dir="${DATA_DIR:-/var/lib/myhttpserver/dokuwiki}"

exec /usr/bin/docker run \
    --name myhttpserver-dokuwiki \
    --pull never \
    --env "DOMAIN=$domain" \
    --publish "$bind_address:$https_port:8000" \
    --volume "$data_dir:/var/lib/dokuwiki" \
    --volume /etc/letsencrypt:/etc/letsencrypt:ro \
    myhttpserver-dokuwiki:current
