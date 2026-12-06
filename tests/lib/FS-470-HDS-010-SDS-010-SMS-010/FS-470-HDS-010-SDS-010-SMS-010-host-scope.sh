#!/usr/bin/env bash
# GAMP-ID: FS-470-HDS-010-SDS-010-SMS-010
# GAMP-SCOPE: software-module-test
# Focused construction test: a host materializes only the overlay members its
# own runtime targets own (FS-130 scoped request, FS-140 scoped output).
#
# Active seeded negatives:
#   SN1: an overlay member placed on another host is not materialized here.
#   SN2: a bundle without canonicalRuntimeTargets fails closed instead of
#        projecting every overlay in the artifact.
set -euo pipefail

repo_root="${SMS_TEST_REPO_ROOT:-$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)}"
cd "${repo_root}"

trace_id="FS-470-HDS-010-SDS-010-SMS-010"
failures=0

record_failure() {
  local message="$1"
  echo "FAIL ${trace_id}: ${message}" >&2
  failures=$((failures + 1))
}

echo "--- ${trace_id}: host-scoped WireGuard materialization ---"

containers_json="$(
  nix eval --impure --no-warn-dirty --json --expr "
    let
      flake = builtins.getFlake (toString \"${repo_root}\");
      system = builtins.currentSystem;
      pkgs = import flake.inputs.nixpkgs { inherit system; };
      lib = pkgs.lib;
      hostModule = flake.libBySystem.\${system}.renderer.hostModule;
      peer = {
        publicKey = \"uK6fX6Hg5MR6pQOSRPFKCFH5hvQ5R8ymMjZtUsua3Qg=\";
        endpoint = \"198.51.100.1:51820\";
        allowedIPs = [ \"0.0.0.0/0\" ];
      };
      model = {
        wgInventory = {
          wg-local = {
            interface = \"wg-local\";
            privateKeyFile = \"/run/secrets/wg-local-private-key\";
            listenPort = 51820;
            peers = [ peer ];
          };
          wg-foreign = {
            interface = \"wg-foreign\";
            privateKeyFile = \"/run/secrets/wg-foreign-private-key\";
            listenPort = 51821;
            peers = [ peer ];
          };
        };
        data.acme.lab.overlays = {
          wg-local = {
            terminateOn = [ \"wg-local-node\" ];
            providerBootstrapDns = [ ];
            nodes.wg-local-node = { addr4 = \"10.66.91.2/32\"; };
          };
          wg-foreign = {
            terminateOn = [ \"wg-foreign-node\" ];
            providerBootstrapDns = [ ];
            nodes.wg-foreign-node = { addr4 = \"10.66.92.2/32\"; };
          };
        };
      };
      canonical = import (toString \"${repo_root}\" + \"/tests/lib/wg-canonical.nix\") model;
      rendererInput = { hostName = \"s-router-nixos\"; } // canonical // {
        canonicalRuntimeTargets = {
          targets = [
            {
              enterprise = \"acme\";
              site = \"lab\";
              target = \"acme-lab-wg-local-node\";
              placementHost = \"s-router-nixos\";
              logicalNode = { name = \"wg-local-node\"; };
            }
            {
              enterprise = \"acme\";
              site = \"lab\";
              target = \"acme-lab-wg-foreign-node\";
              placementHost = \"s-router-elsewhere\";
              logicalNode = { name = \"wg-foreign-node\"; };
            }
          ];
        };
      };
      rendered = hostModule rendererInput { config = { }; inherit lib pkgs; };
    in {
      containers = builtins.attrNames (rendered.content.containers or { });
    }
  "
)"

if echo "${containers_json}" | jq -e '.containers == [ "wg-local-node" ]' >/dev/null 2>&1; then
  echo "PASS ${trace_id}: the local member is materialized and the foreign member is not"
else
  record_failure "expected only wg-local-node in containers, got ${containers_json}"
fi

missing_targets_output="$(
  nix eval --impure --no-warn-dirty --json --expr "
    let
      flake = builtins.getFlake (toString \"${repo_root}\");
      system = builtins.currentSystem;
      pkgs = import flake.inputs.nixpkgs { inherit system; };
      lib = pkgs.lib;
      hostModule = flake.libBySystem.\${system}.renderer.hostModule;
      model = {
        wgInventory.wg-local = {
          interface = \"wg-local\";
          privateKeyFile = \"/run/secrets/wg-local-private-key\";
          listenPort = 51820;
          peers = [{
            publicKey = \"uK6fX6Hg5MR6pQOSRPFKCFH5hvQ5R8ymMjZtUsua3Qg=\";
            endpoint = \"198.51.100.1:51820\";
            allowedIPs = [ \"0.0.0.0/0\" ];
          }];
        };
        data.acme.lab.overlays.wg-local = {
          terminateOn = [ \"wg-local-node\" ];
          providerBootstrapDns = [ ];
          nodes.wg-local-node = { addr4 = \"10.66.91.2/32\"; };
        };
      };
      canonical = import (toString \"${repo_root}\" + \"/tests/lib/wg-canonical.nix\") model;
      withoutTargets = builtins.removeAttrs canonical [ \"canonicalRuntimeTargets\" ];
      rendererInput = { hostName = \"s-router-nixos\"; } // withoutTargets;
      rendered = hostModule rendererInput { config = { }; inherit lib pkgs; };
    in builtins.attrNames (rendered.content.containers or { })
  " 2>&1
)" && {
  record_failure "a bundle without canonicalRuntimeTargets was accepted"
} || {
  if grep -Fq "${trace_id}: WireGuard hostModule requires the bundle's canonicalRuntimeTargets" <<<"${missing_targets_output}"; then
    echo "PASS ${trace_id}: a bundle without canonicalRuntimeTargets fails closed"
  else
    record_failure "missing canonicalRuntimeTargets produced the wrong diagnostic"
    printf '%s\n' "${missing_targets_output}" >&2
  fi
}

if (( failures > 0 )); then
  echo "FAIL ${trace_id}: ${failures} check(s) failed" >&2
  exit 1
fi

echo "PASS ${trace_id}: WireGuard materialization is scoped to the host's runtime targets"
