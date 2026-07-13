SHELL := /bin/sh

DOMAIN ?= myhttp.nanora.work
HTTPS_PORT ?= 8000
LETSENCRYPT_EMAIL ?=
BIND_ADDRESS ?= 0.0.0.0
DATA_DIR ?= /var/lib/myhttpserver/dokuwiki
BACKUP_DIR ?= /var/backups/myhttpserver-dokuwiki

.PHONY: help install update status logs backup uninstall

help:
	@echo "make install   - Debian/Ubuntu VMに初回導入"
	@echo "make update    - 最新ソースを取得し、バックアップ後に更新"
	@echo "make status    - systemdサービスの状態を表示"
	@echo "make logs      - サーバーログを追跡"
	@echo "make backup    - DokuWiki永続データをバックアップ"
	@echo "make uninstall - サービスのみ削除（データは保持）"

install:
	sudo env DOMAIN="$(DOMAIN)" HTTPS_PORT="$(HTTPS_PORT)" LETSENCRYPT_EMAIL="$(LETSENCRYPT_EMAIL)" BIND_ADDRESS="$(BIND_ADDRESS)" DATA_DIR="$(DATA_DIR)" BACKUP_DIR="$(BACKUP_DIR)" ./deploy/vm/install.sh

update:
	sudo ./deploy/vm/update.sh

status:
	sudo systemctl status myhttpserver-dokuwiki.service

logs:
	sudo journalctl -u myhttpserver-dokuwiki.service -f

backup:
	sudo ./deploy/vm/backup.sh

uninstall:
	sudo ./deploy/vm/uninstall.sh
