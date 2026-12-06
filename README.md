# network-renderer-wireguard

`network-renderer-wireguard` emits WireGuard/OpenVPN-style provider runtime
material from explicit provider contracts.

It is a provider renderer, not a forwarding model.

Pipeline position: this repository is downstream of the validated canonical
bundle emitted by `network-realization-model` and upstream of runtime consumers
such as NixOS modules or lab orchestration.

Migration, deviation, exception, transition, or temporary compatibility behavior
must be explicit in the README, tests, and owning layer before it is accepted.

```text
network-control-plane-model -> network-realization-model -> network-renderer-wireguard
```

## Spec Chain

This renderer materializes WireGuard runtime output from explicit CPM provider contracts.
All behavior requirements originate from the FS-470 spec chain.

### Owning Chain: Remote Egress over WireGuard

| Layer | ID | Description |
|-------|----|-------------|
| URS   | Via FS-470 | Provider overlay transport — explicit policy-routed path |
| FS    | FS-470 | Remote Egress over WireGuard — explicit policy-routed path with fail-closed |
| HDS   | FS-470-HDS-010 | WireGuard Remote Egress hardware design — substrate facts (peer ID, tunnel readiness, overlay IPAM authority) |
| SDS   | FS-470-HDS-010-SDS-010 | WireGuard Remote Egress software design — architecture, failure boundaries, overlay identity + IPAM preservation |
| SMS   | FS-470-HDS-010-SDS-010-SMS-010 | **Coordinator** — WireGuard renderer module: `wg` binary in nix store, persistent WireGuard interface, service name `s88-provider-interface-wg-egress.service` (SMT: OK) |
| SMS   | FS-470-HDS-010-SDS-010-SMS-020 | Overlay IPAM binding — WireGuard addresses validate against overlay's IPAM authority |
| SMS   | FS-470-HDS-010-SDS-010-SMS-030 | Unrelated pool denial — no reuse of management/tenant/client-prefix pools |
| SMS   | FS-470-HDS-010-SDS-010-SMS-040 | Bootstrap payload separation — DNS/bootstrap facts separate from payload reachability |

### SMT Status (2026-06-12)

- FS-470-HDS-010-SDS-010-SMS-010 (Coordinator): **OK** — All child atoms tested at `network-renderer-wireguard@819faed`
- FS-470-HDS-010-SDS-010-SMS-020 through FS-470-HDS-010-SDS-010-SMS-040: **OK** —
  Full suite PASS
- All child SMS rows delegate to coordinator. Coordinator has no independent construction beyond child module contracts.

### Pipeline

```
network-labs (intent + inventory) → compiler → NFM → CPM → realization → network-renderer-wireguard
```

Required semantic input: one schema-validated canonical bundle containing the
CPM-derived provider-neutral output, including overlay runtime data and provider
contracts. An optional normalized platform-binding bundle may carry multiple
binding categories under one identity and schema. Per FS-983 and FS-166, the
renderer does not parse raw intent, inventory, unvalidated CPM output, or
provider profile files for network meaning.

### FS-470-HDS-010-SDS-010-SMS-010 Key Requirements

- Container definition MUST include `wg` binary in nix store closure
- Persistent WireGuard interface required (no bash wrapper that exits)
- Service name: `s88-provider-interface-wg-egress.service`

### Owning Repository

Construction tests: `network-renderer-wireguard/tests/`

## Contract

- The forwarding model and CPM/provider contract are the semantic source of
  truth; realization provides the only accepted renderer boundary.
- This renderer consumes explicit provider runtime contracts from a validated
  canonical bundle and emits NixOS module material.
- Missing, partial, or inconsistent provider input must fail evaluation through
  visible assertions or missing-field errors.
- An enabled health probe must name a canonical target source:
  `services.healthCheck.target4`, or the `profile.generatedPeer.dnsFile` the
  runtime reads its in-tunnel DNS gateway from. Enabling the probe with
  neither is a missing-field error, not a case for a default, and a literal
  `target4` must be an address. `services.healthCheck.interval` is required
  whenever the probe is enabled. The rule lives in
  `s88/ControlModule/provider-contract.nix` and is enforced on the production
  path (`buildWireGuardProviderRenderResult`), not only in test fixtures.
- Renderer output must be deterministic for the same provider contract.

## Allowed

- Import WireGuard or OpenVPN provider profiles through NetworkManager from an
  explicit profile path and format.
- Render provider LAN, WAN, and VPN interface runtime material from explicit
  contract fields.
- Render source-scoped NAT44/NAT66, DHCPv4, RA/RDNSS, firewall, and health
  checks from explicit contract fields.

## Not Allowed

- Decide tenant forwarding, DNS leak policy, prefix ownership, public ingress,
  router GUA placement, or NAT66 mode locally.
- Infer behavior from provider names, profile contents, interface names, host
  defaults, examples, or current NetworkManager state.
- Treat a commercial imported VPN profile as public-ingress or routed-prefix
  capable unless that authority is explicit in the provider contract.
- Enable NAT66 for routed client GUA mode.

## API

The flake exports:

- `nixosModules.default`
- `nixosModules.wireguard-provider-runtime`
- `libBySystem.<system>.renderer.buildWireGuardProviderRenderResult`
- `libBySystem.<system>.renderer.buildWireGuardProviderRuntimeModule`
- `libBySystem.<system>.renderer.canonical.validateInput`
- `libBySystem.<system>.renderer.canonical.hostModule` — active canonical
  NixOS module entry point
- `libBySystem.<system>.renderer.hostModule` — stale direct-CPM entry retained
  only while existing callers migrate

### canonical.hostModule

The active renderer entry accepts one validated canonical bundle and optionally
one validated platform-binding bundle. The binding bundle may contain interface,
deployment, secret-delivery, lifecycle, and backend bindings, but those
categories share one bundle identity and schema. The realization boundary
rejects raw CPM input and mismatched bundle, target, scope, or release identity
before WireGuard projection starts.

```nix
inputs.network-renderer-wireguard.libBySystem.${system}.renderer.canonical.hostModule {
  bundle = canonicalBundle;
  platformBinding = wireguardPlatformBinding; # optional validated bundle
  hostName = "router-host";
}
```

### Legacy hostModule (stale/superseded)

The retained migration entry accepts pre-compiled CPM output. `wgInventory` and optional
`providerContracts.wireguard` entries are extracted from the CPM model
internally — no separate parameter, no path-based API:

```nix
inputs.network-renderer-wireguard.libBySystem.${system}.renderer.hostModule {
  controlPlane = ...;  # CPM bundle containing control_plane_model (REQUIRED)
  hostName = ...;      # host name (REQUIRED)
  # wgInventory extracted from controlPlane.control_plane_model.wgInventory internally
  # WireGuard provider contracts extracted from
  # controlPlane.control_plane_model.providerContracts.wireguard internally
}
```

When CPM output omits `wgInventory`, the renderer has no WireGuard authority
for that host and creates no WireGuard containers. Live WireGuard overlays must
arrive through CPM-preserved `controlPlane.control_plane_model.wgInventory`;
the renderer must not recover by reading raw inventory or provider profile
files.

When CPM output carries
`controlPlane.control_plane_model.providerContracts.wireguard.<overlayName>`,
`hostModule` imports
the rendered provider runtime module into the generated overlay container
instead of creating the lighter wgInventory-only netdev service for that
overlay. This is the active-lab path for FS-470 remote-egress NAT, DHCP, RA,
DNS, firewall, and tunnel dispatcher materialization. When the provider
contract is absent, `hostModule` preserves the wgInventory-only path and does
not synthesize provider runtime policy.

Generated WireGuard containers are boot-time runtime targets. `hostModule`
sets `containers.<name>.autoStart = true`, uses a private container network
namespace, and grants only the network capabilities required for WireGuard,
nftables, and health probes (`CAP_NET_ADMIN`, `CAP_NET_RAW`). Secret file paths
under `/run/secrets/` are passed through as exact read-only nspawn binds.
Secret creation remains the host/lab SOPS responsibility.

When a provider contract sets `runtime.ownNetworkStack = true`, the runtime
module creates the explicit contract LAN interface as a dummy netdev so DHCP
and RA services bind to a real interface inside the private namespace.

### buildWireGuardProviderRenderResult / buildWireGuardProviderRuntimeModule

Example library use:

```nix
inputs.network-renderer-wireguard.libBySystem.${system}.renderer.buildWireGuardProviderRenderResult providerContract
inputs.network-renderer-wireguard.libBySystem.${system}.renderer.buildWireGuardProviderRuntimeModule providerContract
```

## S88 Layout

The renderer keeps provider projection logic in S88 ControlModule files:

- `s88/ControlModule/canonical-input.nix` reads the declared canonical collections from the validated bundle and fails closed on a missing one.
- `s88/ControlModule/provider-contract.nix` validates and normalizes explicit provider contracts.
- `s88/ControlModule/firewall-nat.nix` projects contract-derived nft/NAT material.
- `s88/ControlModule/addressing-services.nix` projects DHCPv4 and RA/RDNSS service material.
- `s88/ControlModule/tunnel-runtime.nix` projects NetworkManager import, dispatcher, and health-check runtime material.
- `s88/ControlModule/render-result.nix` assembles the generic provider render result.

`modules/wireguard-provider-runtime.nix` binds those ControlModules into a
NixOS module. It must not regain provider semantics inline.

## Tests

Run the whole suite from the repository root, the way CI does:

```bash
NETWORK_REPO_DIRECT_TEST_OK=1 ./run-all-tests.sh   # parallel, auto-discovered
```

`run-all-tests.sh` discovers entrypoints through the shared
`scripts/lib/discover-tests.sh` contract (byte-identical across the `network-*`
repositories), runs them in parallel, and ends with `nix flake check`. Cases
under `tests/lib/` are helpers invoked by an entrypoint, not entrypoints
themselves.

`tests/test.sh` is the serial equivalent: same discovery, one case at a time.

```bash
NETWORK_REPO_DIRECT_TEST_OK=1 ./tests/test.sh
```

The `NETWORK_REPO_DIRECT_TEST_OK=1` matters. Without it the runner treats a
direct in-repo run as partial and warns, because the acceptance path is the
locked full `network-*` sweep; setting it states that you intend a focused run.
