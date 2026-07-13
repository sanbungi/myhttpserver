#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: make uninstall" >&2
    exit 1
fi

systemctl disable --now myhttpserver-dokuwiki.service 2>/dev/null || true
rm -f /etc/systemd/system/myhttpserver-dokuwiki.service
rm -f /usr/local/libexec/myhttpserver-dokuwiki-run
rm -f /etc/letsencrypt/renewal-hooks/deploy/restart-myhttpserver-dokuwiki
systemctl daemon-reload

echo "Service removed. DokuWiki data and backups were preserved."
