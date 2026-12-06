# THE CONSUMED-PATH DECLARATION FOR network-renderer-wireguard.
#
# FS-172-HDS-020-SDS-010-SMS-010: "every canonical JSON pointer a repository reads
# is declared, and every declared pointer is actually read". The audit is
# `tests/FS-172-HDS-020-SDS-010-SMS-010-boundary-manifest.sh`.
#
# AUTHOR IT FROM THE FS ROWS THIS REPOSITORY IMPLEMENTS, NOT FROM WHAT THE CODE
# READS. A declaration copied out of the source describes the current
# implementation, which is what the audit exists to constrain; adding a path to
# silence the audit is a lie about the boundary (FS-172-HDS-020-SDS-010-SMS-010 §Module Responsibilities).
#
# Entries are EXACT dotted pointers with the FS row that grants each one, e.g.
#
#   { pointer = "canonicalInterfaces.identity.name"; fs = "FS-310-HDS-040-SDS-010-SMS-100"; }
#
# A wildcard, a bracket, a prefix or a bare section name fails as BOUNDARY_CONTRACT_WIDENED.
[
  # FS-470-HDS-010-SDS-010-SMS-010 Consumed Interfaces: "Canonical
  # runtime-target records for the requested host: the member ownership and
  # placement authority that decides which overlay members this host
  # materializes." The records are published as the `targets` list of the
  # canonical runtime-target collection; the renderer selects its own members
  # from `placementHost` and `logicalNode.name` and derives no ownership.
  {
    pointer = "canonicalRuntimeTargets.targets";
    fs = "FS-470-HDS-010-SDS-010-SMS-010";
    why = "the per-host member ownership and placement authority; the renderer materializes only the overlay members these records assign to the requested host";
  }

  # FS-470-HDS-010-SDS-010-SMS-010 Consumed Interfaces: "Canonical provider
  # records: provider identity, endpoint and address authority, route
  # expectations, DNS-policy bindings, and upstream CPM provenance."
  # FS-470-HDS-010-SDS-010-SMS-022 projects the WireGuard provider posture from
  # the canonical overlay record: the provider, the provider material and the
  # provider contract ride one record, keyed by overlay name, and are mapped by
  # direct read.
  {
    pointer = "canonicalOverlays.byOverlay";
    fs = "FS-470-HDS-010-SDS-010-SMS-022";
    why = "the canonical overlay record per overlay name: provider identity, provider material (interface and peers) and the provider contract the WireGuard runtime is projected from";
  }

  # FS-310-HDS-040-SDS-010-SMS-100 Renderer Canonical-Only Consumption names the
  # validated canonical bundle as this renderer's only network-semantic input,
  # and FS-310-HDS-040-SDS-010's renderer requirement matrix names Sites as the
  # canonical site collection network-renderer-wireguard maps. The site record's
  # overlay list carries the membership this host's tunnels terminate on, the
  # per-node overlay addresses and the provider bootstrap DNS facts; the
  # renderer reads those named fields and re-derives none of them.
  {
    pointer = "canonicalSites.overlays";
    fs = "FS-310-HDS-040-SDS-010-SMS-100";
    why = "the published overlay topology records: which nodes terminate an overlay, their overlay addresses and the provider bootstrap DNS facts the WireGuard runtime carries";
  }
]
