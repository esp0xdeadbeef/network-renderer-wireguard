# THE NAMED READER FOR THE CANONICAL COLLECTIONS THIS RENDERER MAPS.
#
# FS-172-HDS-020-SDS-010-SMS-010 (predicate `BND-PATH-DECL-BASE`): the
# declaration in `boundary/consumed-paths.nix` names every canonical pointer
# this repository reads, and this module is the production read the audit
# compares it against. The read used to sit in `flake.nix`, which the audit's
# production source set does not include, so a truthful declaration was
# reported as `BOUNDARY_PATH_DEAD` -- the audit could not see the read set.
#
# The facts are read by name, once, and narrowed to the fields the renderer
# maps. Nothing here supplies network meaning: a collection or field the
# validated bundle does not carry is a fail-closed error, never a default.
#
#   canonicalSites.overlays            FS-310-HDS-040-SDS-010-SMS-100
#   canonicalRuntimeTargets.targets    FS-470-HDS-010-SDS-010-SMS-010
#   canonicalOverlays.byOverlay        FS-470-HDS-010-SDS-010-SMS-022
#
# FS-470-HDS-010-SDS-010-SMS-021 requires the renderer to accept network
# meaning only through one validated canonical realization bundle; the caller
# runs `validateRendererInput` before this reader.
{ bundle }:

let
  canonicalSites = (bundle.canonical or { }).canonicalSites or (throw
    "WireGuard renderer requires the bundle's canonicalSites");
  canonicalOverlays = (bundle.canonical or { }).canonicalOverlays or (throw
    "WireGuard renderer requires the bundle's canonicalOverlays");
  canonicalRuntimeTargets = (bundle.canonical or { }).canonicalRuntimeTargets or (throw
    "WireGuard renderer requires the bundle's canonicalRuntimeTargets");
in
{
  canonicalSites = {
    overlays = canonicalSites.overlays or (throw
      "WireGuard renderer requires the bundle's canonicalSites.overlays");
  };
  canonicalOverlays = {
    byOverlay = canonicalOverlays.byOverlay or (throw
      "WireGuard renderer requires the bundle's canonicalOverlays.byOverlay");
  };
  canonicalRuntimeTargets = {
    targets = canonicalRuntimeTargets.targets or (throw
      "WireGuard renderer requires the bundle's canonicalRuntimeTargets.targets");
  };
}
