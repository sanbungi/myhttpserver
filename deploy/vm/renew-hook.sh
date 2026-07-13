#!/bin/sh
set -eu

if systemctl is-enabled --quiet myhttpserver-dokuwiki.service; then
    systemctl restart myhttpserver-dokuwiki.service
fi
