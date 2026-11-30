# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors
#
# PROVISIONAL Nix flake: `flake.lock` is not yet committed and will be generated
# and pinned by Nix CI once Phase 2 formal verification workflows run on Linux/Nix.
{
  description = "Rezolv — Provisional Bend 2.0.40 + Lean 4 BendTT + Node 22 verification environment";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # Target Bend 2 (bendlang/bend) release v2.0.40 (pin exact rev when Nix CI generates flake.lock)
    bend.url = "github:bendlang/bend/v2.0.40";
  };

  outputs = { self, nixpkgs, flake-utils, bend }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        bendPkg = bend.packages.${system}.default;
      in
      {
        devShells.default = pkgs.mkShell {
          name = "rezolv-formal-dev";
          packages = [
            bendPkg
            pkgs.lean4
            pkgs.nodejs_22
            pkgs.reuse
          ];
          shellHook = ''
            export BEND_VERSION_PIN="2.0.40"
            if [ -d "${bendPkg}/share/bendtt" ]; then
              export BENDTT="${bendPkg}/share/bendtt"
            fi
          '';
        };
      });
}
