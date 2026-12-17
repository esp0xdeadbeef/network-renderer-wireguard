#!/usr/bin/env bash
# GAMP-ID: SMT-WG-COBALT-SAT-RUNTIME-FIXES-001
# GAMP-SCOPE: software-module-test
#
# Focused WireGuard provider runtime regressions found on the emulated cobalt
# SAT: the provider container must not fail boot on Wi-Fi/wait-online units,
# the dispatcher must wait for NetworkManager itself, its outer fwmark rule must
# precede modeled policy rules (priority 100), and the ready target must order
# after the dispatcher without the dispatcher recursively starting it.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$(mktemp)"
trap 'rm -f "${out}"' EXIT

REPO_ROOT="${repo_root}" nix eval --no-write-lock-file --impure --json --expr '
let
  repo = builtins.getEnv "REPO_ROOT";
  flake = builtins.getFlake ("path:" + repo);
  system = builtins.currentSystem;
  baseContract = {
    id = "cobalt-sat-provider";
    provider = { class = "commercial-imported"; mode = "egress-only"; prefixAuthority = "none"; };
    interfaces = { wan = "eth0"; lan = "lan0"; vpn = "wg0"; };
    profile = { mode = "profile-import"; path = "/run/test-provider/wg.conf"; format = "wireguard"; };
    dns.mode = "default";
    firewall = { mode = "dedicated-gateway"; allowLanToVpn = true; denyLanToWan = true; denyWanToLan = true; };
    runtime.uuidFile = "/run/network-renderer-wireguard/test-provider.uuid";
    publicIngress = [ ];
    portForwards = [ ];
    lan = { ipv4.address = "10.66.0.1/24"; ipv6.address = "fd42:66::1/64"; };
    nat = {
      ipv4 = { enable = true; sourceCidrs = [ "10.66.0.0/24" ]; };
      ipv6 = { enable = true; sourceCidrs = [ "fd42:66::/64" ]; };
    };
    services = {
      dhcp4 = { enable = true; subnet = "10.66.0.0/24"; pool = "10.66.0.100 - 10.66.0.200"; gateway = "10.66.0.1"; dns = [ "10.66.0.1" ]; leaseFile = "/var/lib/kea/dhcp4.leases"; };
      ra = { enable = true; prefix = "fd42:66::/64"; rdnss = [ "fd42:66::1" ]; };
      healthCheck.enable = false;
    };
  };
  evaluated = import (flake.inputs.nixpkgs + "/nixos/lib/eval-config.nix") {
    inherit system;
    modules = [
      flake.nixosModules.default
      { services.network-renderer-wireguard.providerRuntime = { enable = true; providerContract = baseContract; }; }
    ];
  };
  cfg = evaluated.config;
  dispatcher = cfg.systemd.services.wireguard-provider-dispatcher;
  ready = cfg.systemd.targets.wireguard-provider-ready;
  tunnelSource = builtins.readFile (repo + "/s88/ControlModule/tunnel-runtime.nix");
  hasLineContaining = needle: text:
    builtins.any (line: builtins.match (".*" + needle + ".*") line != null) (builtins.filter builtins.isString (builtins.split "\n" text));
  checks = {
    nmWaitOnlineDisabled = (cfg.systemd.services.NetworkManager-wait-online.enable or null) == false;
    wirelessDisabled = cfg.networking.wireless.enable == false;
    wpaDisabled = (cfg.systemd.services.wpa_supplicant.enable or null) == false;
    dispatcherUsesNM = (dispatcher.after or [ ]) == [ "NetworkManager.service" ]
      && builtins.elem "NetworkManager.service" (dispatcher.requires or [ ]);
    dispatcherWaitsNM =
      hasLineContaining "nmcli -t -f RUNNING general" tunnelSource
      && hasLineContaining "NetworkManager did not become ready" tunnelSource;
    fwmarkPriority100 =
      hasLineContaining "ip rule add priority 100 fwmark" tunnelSource
      && hasLineContaining "ip -6 rule add priority 100 fwmark" tunnelSource
      && !(hasLineContaining "ip rule add priority 32700 fwmark" tunnelSource);
    noReadyTargetStart = !(hasLineContaining "systemctl start wireguard-provider-ready.target" tunnelSource);
    readyRequiresDispatcher =
      builtins.elem "wireguard-provider-dispatcher.service" (ready.requires or [ ])
      && builtins.elem "wireguard-provider-dispatcher.service" (ready.after or [ ]);
    readyWanted = builtins.elem "multi-user.target" (ready.wantedBy or [ ]);
  };
in {
  ok = builtins.all (name: checks.${name}) (builtins.attrNames checks);
  failed = builtins.filter (name: !(checks.${name})) (builtins.attrNames checks);
  inherit checks;
}
' >"${out}"

python3 - "${out}" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
if not d["ok"]:
    print("FAIL cobalt-sat-wireguard-runtime-fixes: " + ", ".join(d["failed"]), file=sys.stderr)
    print(json.dumps(d["checks"], indent=2), file=sys.stderr)
    raise SystemExit(1)
print("PASS cobalt-sat-wireguard-runtime-fixes: NM readiness, fwmark priority, ready ordering, no wireless units")
PY
