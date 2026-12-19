#!/bin/sh
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
#
# Stops the daemon before the program is taken away, and removes the firewall
# rules that a stopped daemon leaves behind, so that no address of a zone
# that fails closed stays shut with no program to open it. An upgrade keeps the
# service and its rules: only a removal runs this.
case "${1:-}" in
  0|remove|purge)
    systemctl stop pqc-netgate.service || true
    pqc-netgate release --force || true
    ;;
esac
