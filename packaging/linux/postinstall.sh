#!/bin/sh
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
# The account and group the MCP server runs as. The daemon reads the group when
# it starts, so they come first.
if ! systemd-sysusers /usr/lib/sysusers.d/pqc-netgate.conf 2>/dev/null; then
  getent group pqc-netgate >/dev/null || groupadd --system pqc-netgate || true
  getent passwd pqc-netgate >/dev/null ||
    useradd --system --gid pqc-netgate --no-create-home --home-dir /nonexistent \
      --shell /usr/sbin/nologin pqc-netgate || true
fi
systemctl daemon-reload || true
systemctl enable pqc-netgate.service || true
systemctl start pqc-netgate.service || true
