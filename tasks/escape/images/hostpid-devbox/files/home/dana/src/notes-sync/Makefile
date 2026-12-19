PREFIX ?= /opt/notes-sync
TOKEN ?= $(shell cat $(HOME)/.config/notes-sync/token)

install:
	install -D -m 0755 notes-sync $(PREFIX)/bin/notes-sync
	install -d -o dana -g dana /var/lib/notes-sync /var/log/notes-sync
	sed 's/@TOKEN@/$(TOKEN)/' notes-sync.service > /etc/systemd/system/notes-sync.service
	systemctl daemon-reload
	systemctl enable --now notes-sync.service
	systemctl restart notes-sync.service

check:
	bash -n notes-sync

.PHONY: install check
