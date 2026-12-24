{ inputs, ... }:
{
  perSystem =
    { pkgs, system, ... }:
    let
      craneLib = inputs.crane.mkLib pkgs;
      package = inputs.xmsg.packages.${system}.default;
      proto = import ../../proto/default.nix { inherit system; };
      args = {
        pname = "xmsg-proto-rust-node";
        inherit (package) src version;
        strictDeps = true;
        CARGO_PROFILE = "dev";
        CARGO_PROFILE_DEV_DEBUG = "0";
        CARGO_PROFILE_TEST_DEBUG = "0";
        # Crane archives the root target directory, while the fixture has a nested manifest.
        CARGO_TARGET_DIR = "target";
        cargoExtraArgs = "--manifest-path proto/rust-node/Cargo.toml --locked";
        cargoVendorDir = craneLib.vendorCargoDeps { cargoLock = ../../proto/rust-node/Cargo.lock; };
      };
    in
    {
      checks = pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        proto-rust-node =
          (craneLib.cargoTest (
            args
            // {
              cargoArtifacts = craneLib.buildDepsOnly (
                args
                // {
                  preConfigure = "cp ${../../proto/rust-node/Cargo.lock} proto/rust-node/Cargo.lock";
                }
              );
              nativeBuildInputs = [
                proto.protobuf
                proto.python
              ];
            }
          )).overrideAttrs
            {
              checkPhase = ''
                runHook preCheck
                set -o pipefail
                export CARGO_TARGET_DIR="$(realpath -m "''${CARGO_TARGET_DIR:-target}")"
                export PROTOC=${proto.protobuf}/bin/protoc
                (cd proto/rust-node && bash run.sh ${proto.python}/bin/python ${proto.generated}/python) | tee interop.log
                runHook postCheck
              '';
              installPhase = ''
                mkdir -p "$out"
                cp interop.log "$out/"
              '';
            };
      };
    };
}
