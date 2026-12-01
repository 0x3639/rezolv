# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Rezolv Contributors
#
# Reproducible Nix flake for Bend 2.0.40 + Lean 4 BendTT kernel + Node 22.
{
  description = "Rezolv — Pinned Bend 2.0.40 + Lean 4 BendTT + Node 22 verification environment";

  inputs = {
    # Pinned revisions for reproducible CI and binary-cache hits.
    nixpkgs.url = "github:NixOS/nixpkgs/e713fda5ec9fad59317d86214b1ee646a11896ea";
    flake-utils.url = "github:numtide/flake-utils/cd489559845d81f673a12885576016c65cbe9363";
    # Commit right after v2.0.40 where bendlang/bend's flake.nix bumps ver to 2.0.40.
    bend = {
      url = "github:bendlang/bend/222de9901d4e3551c2b347da02e02a10098a28b2";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, flake-utils, bend }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        bendPkg = bend.packages.${system}.default;
        # Prebuild the BendTT Lean 4 kernel from Bend's bundled bendtt.lean so
        # `bend --verdict` runs hermetically via $BENDTT without needing elan
        # or matching Bend's hardcoded Lean 4.34.0 runtime check.
        bendttPkg = pkgs.stdenv.mkDerivation {
          pname = "bendtt";
          version = "2.0.40";
          dontUnpack = true;
          nativeBuildInputs = [ pkgs.lean4 ];
          buildInputs = [
            pkgs.gmp
            pkgs.libuv
            pkgs.openssl
          ];
          buildPhase = ''
            runHook preBuild
            cp ${bendPkg}/libexec/bend/bend2/bendtt.lean ./bendtt.lean
            lean -c bendtt.c bendtt.lean
            leanc -O3 -DNDEBUG bendtt.c -o bendtt
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            mkdir -p $out/bin
            install -m755 bendtt $out/bin/bendtt
            runHook postInstall
          '';
        };
      in
      {
        devShells.default = pkgs.mkShell {
          name = "rezolv-formal-dev";
          packages = [
            bendPkg
            bendttPkg
            pkgs.lean4
            pkgs.nodejs_22
            pkgs.reuse
          ];
          shellHook = ''
            export BEND_VERSION_PIN="2.0.40"
            export BENDTT="${bendttPkg}/bin/bendtt"
          '';
        };
      });
}
