#!/usr/bin/env bash
# Check the installed daemon's support report against the headless deployment.
# Only the top-level announced set counts; closed rows keep their wire name in
# the detail table and must not satisfy readiness.
set -euo pipefail

report="${1:-}"
if [[ -z "$report" ]]; then
    report="$(cat)"
fi

announced="$(printf '%s' "$report" | grep -o '"announced":\[[^]]*\]' | head -1 || true)"
if [[ -z "$announced" ]]; then
    echo "install: readiness report has no top-level announced list" >&2
    exit 4
fi
if [[ "$announced" != *'"buffer.v1"'* ]]; then
    echo "install: readiness report does not announce buffer.v1" >&2
    exit 4
fi
if [[ "$announced" == *'"render.v1"'* ]]; then
    echo "install: headless readiness must not announce render.v1 without a managed render path" >&2
    exit 4
fi
echo "readiness: ok (installed daemon announced buffer.v1)"
