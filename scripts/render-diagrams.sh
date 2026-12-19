#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
# Render the Mermaid sources in diagrams/ to PNG.
#
# Each diagrams/<slug>.mmd becomes diagrams/<slug>.png, so that the documents
# can link to an image as well as embed the Mermaid block.
#
# Usage:
#   ./scripts/render-diagrams.sh            render every diagram
#   ./scripts/render-diagrams.sh overview   render the named diagrams only
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIAGRAMS="$ROOT/diagrams"

if [ ! -d "$DIAGRAMS" ]; then
    printf 'there is no diagrams directory\n' >&2
    exit 0
fi

# The renderer drives a headless browser. Use the browser the machine
# already has instead of downloading another one.
if [ -z "${PUPPETEER_EXECUTABLE_PATH:-}" ]; then
    for candidate in /usr/bin/google-chrome /usr/bin/chromium /usr/bin/chromium-browser; do
        if [ -x "$candidate" ]; then
            export PUPPETEER_EXECUTABLE_PATH="$candidate"
            break
        fi
    done
fi

MMDC="${MMDC:-npx --yes @mermaid-js/mermaid-cli@11.4.2}"

rendered=0
for source in "$DIAGRAMS"/*.mmd; do
    [ -e "$source" ] || continue
    name="$(basename "$source" .mmd)"
    if [ $# -gt 0 ]; then
        wanted=0
        for want in "$@"; do
            [ "$want" = "$name" ] && wanted=1
        done
        [ "$wanted" = "1" ] || continue
    fi
    printf 'rendering %s\n' "$name"
    $MMDC --input "$source" --output "$DIAGRAMS/$name.png" --backgroundColor white --scale 2
    rendered=$((rendered + 1))
done

printf '%d diagram(s) rendered\n' "$rendered"
