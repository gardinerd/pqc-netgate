#!/bin/sh
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
#
# Check what an installed package left on a Linux or macOS machine. The
# install-test workflow runs it after it installs the package.
#
# Usage: install-check.sh linux|macos
set -u
platform="${1:-linux}"
fail=0
need() {
  if [ "$1" = "file" ] && [ ! -e "$2" ]; then echo "missing: $2" >&2; fail=1; return; fi
  echo "ok: $2"
}

case "$platform" in
  linux)
    bin=/usr/bin/pqc-netgate
    share=/usr/share/pqc-netgate
    need file "$bin"
    need file /etc/pqc-netgate/policy.toml
    need file /etc/systemd/system/pqc-netgate.service
    need file /etc/systemd/system/pqc-netgate-mcp.service
    need file /usr/lib/sysusers.d/pqc-netgate.conf
    for name in audit-only edr-linux edr-windows; do need file "$share/examples/$name.toml"; done
    need file "$share/.rules.lock"
    need file "$share/.mcp-schema-lock"
    need file "$share/.mcp-safety-annotations-lock"
    if ! getent passwd pqc-netgate >/dev/null; then echo "missing: the pqc-netgate account" >&2; fail=1; fi
    if ! getent group pqc-netgate >/dev/null; then echo "missing: the pqc-netgate group" >&2; fail=1; fi
    shell="$(getent passwd pqc-netgate | cut -d: -f7)"
    case "$shell" in
      */nologin|*/false) echo "ok: the account cannot log in" ;;
      *) echo "the account has the login shell $shell" >&2; fail=1 ;;
    esac
    # The packaged policy gives the group read access to the daemon, which is
    # how the MCP server gets by without root.
    grep -q 'read_group = "pqc-netgate"' /etc/pqc-netgate/policy.toml \
      || { echo "the packaged policy does not set read_group" >&2; fail=1; }
    policies="/etc/pqc-netgate/policy.toml $share/examples/audit-only.toml $share/examples/edr-linux.toml $share/examples/edr-windows.toml"
    ;;
  macos)
    bin=/usr/local/bin/pqc-netgate
    need file "$bin"
    need file /etc/pqc-netgate/policy.toml
    need file /Library/LaunchDaemons/io.github.gardinerd.pqc-netgate.plist
    policies="/etc/pqc-netgate/policy.toml"
    ;;
  *) echo "usage: $0 linux|macos" >&2; exit 2 ;;
esac

if ! "$bin" version; then echo "the program does not run" >&2; fail=1; fi
for policy in $policies; do
  if "$bin" policy check --config "$policy" >/dev/null; then echo "ok: policy check passes on $policy"
  else echo "policy check fails on $policy" >&2; fail=1; fi
done
# doctor reports problems with the host by its exit code, and a machine with
# no daemon running has some. It has to run and print something.
if [ -z "$("$bin" doctor 2>&1)" ]; then echo "doctor printed nothing" >&2; fail=1; fi
exit "$fail"
