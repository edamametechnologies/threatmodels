#!/bin/sh

# GNOME's lock setting. Without gsettings or without its schema (a server, a
# CI machine, another desktop) nothing was measured, and the check says so.
if ! command -v gsettings >/dev/null 2>&1; then
    echo "check could not tell: gsettings is not installed" >&2
    exit 1
fi
if ! lock_enabled=$(LANG=C gsettings get org.gnome.desktop.screensaver lock-enabled 2>/dev/null); then
    echo "check could not tell: the GNOME screen lock setting cannot be read" >&2
    exit 1
fi
case "$lock_enabled" in
    *true*) ;;
    *) echo screensaver_lock_disabled ;;
esac
