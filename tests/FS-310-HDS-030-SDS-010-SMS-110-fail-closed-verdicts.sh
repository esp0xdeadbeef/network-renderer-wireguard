#!/usr/bin/env bash
# GAMP-ID: RTM-GUARD-WG-FS-310-HDS-030-SDS-010-SMS-110-FAIL-CLOSED-VERDICTS-001
# GAMP-SCOPE: construction-test
#
# Fail-closed verdicts for the wireguard renderer.
#
# The renderer emits nft chains that decide whether provider traffic is forwarded
# between the LAN and the tunnel. A default that allows is a default that fails
# open, so this test pins two things the renderer must never regress:
#
#   1. every filter chain hooked on forward or input is emitted with policy drop;
#   2. no verdict may be derived from absent input by defaulting to accept.
#
# The output chain is deliberately not covered by (1): it carries traffic the
# provider host itself originates (wireguard handshakes, DNS), whose policy is a
# stated design choice rather than a default over someone else's traffic.
#
# nat/route chains are equally exempt: an nft nat chain must default to accept to
# be usable, and the rules inside it decide what is translated.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_root="${repo_root}/s88"

fail() {
  echo "FAIL wireguard-fail-closed-verdicts: $*" >&2
  exit 1
}

[[ -d "${source_root}" ]] || fail "expected emission sources under ${source_root}"

# --- 1. filter hooks the renderer forwards for must default to drop ---------
accept_hooks="$(
  grep -rn --include='*.nix' -E 'type filter hook (forward|input).*policy accept' "${source_root}" || true
)"
if [[ -n "${accept_hooks}" ]]; then
  echo "${accept_hooks}" >&2
  fail "a filter chain hooked on forward/input defaults to accept"
fi

drop_hooks="$(
  { grep -rn --include='*.nix' -cE 'type filter hook (forward|input).*policy drop' "${source_root}" || true; } \
    | awk -F: '{ total += $NF } END { print total + 0 }'
)"
[[ "${drop_hooks}" -ge 2 ]] \
  || fail "expected forward and input chains to be emitted with policy drop, found ${drop_hooks}"

# --- 2. no verdict default may allow ---------------------------------------
fail_open_defaults="$(
  grep -rn --include='*.nix' -E '(\?|or|else)[[:space:]]+"(accept|allow)"' "${source_root}" || true
)"
if [[ -n "${fail_open_defaults}" ]]; then
  echo "${fail_open_defaults}" >&2
  fail "verdict defaults that allow are present"
fi

echo "PASS wireguard-fail-closed-verdicts: forward/input hooks drop by default, no fail-open verdict defaults"
