#!/bin/sh
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
case "${1:-}" in
  0|remove|purge) systemctl disable --now pqc-netgate.service || true ;;
esac
systemctl daemon-reload || true
