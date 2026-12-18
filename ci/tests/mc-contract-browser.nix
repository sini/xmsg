{ inputs, lib, ... }:
{
  perSystem =
    { pkgs, system, ... }:
    let
      craneLib = inputs.crane.mkLib pkgs;
      package = inputs.xmsg.packages.${system}.default;
      py = pkgs.python3.withPackages (ps: [ ps.playwright ]);
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        mc-contract-browser =
          (craneLib.buildPackage {
            pname = "xmsg-mc-contract-browser";
            version = package.version;
            src = package.src;
            strictDeps = true;
            CARGO_PROFILE = "dev";
            FONTCONFIG_FILE = import ./_browser-fonts.nix pkgs;
            cargoArtifacts = inputs.self.checks.${system}.tests.cargoArtifacts;
            cargoExtraArgs = "--locked --bin xmsg --features mc-contracts";
            nativeBuildInputs = [
              pkgs.protobuf
              py
              pkgs.chromium
              pkgs.openssl
            ];
            doCheck = true;
          }).overrideAttrs
            {
              checkPhase = ''
                runHook preCheck
                set -o pipefail
                export HOME="$TMPDIR/browser-home"
                export XDG_CONFIG_HOME="$TMPDIR/browser-config"
                export XDG_CACHE_HOME="$TMPDIR/browser-cache"
                mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
                python3 tests/browser_run.py tests/mc_contract_browser.py \
                  "''${CARGO_TARGET_DIR:-target}/debug/xmsg" | tee mc-contract-browser.log
                runHook postCheck
              '';
              installPhase = ''
                mkdir -p "$out"
                cp mc-contract-browser.log "$out/"
              '';
            };
      };
    };
}
