{ inputs, ... }:
{
  perSystem =
    { pkgs, ... }:
    let
      lib = pkgs.lib;
      craneLib = inputs.crane.mkLib pkgs;
      src = lib.cleanSourceWith {
        src = ../..;
        filter =
          path: type:
          let
            rel = lib.removePrefix ((toString ../..) + "/") (toString path);
          in
          rel == "Cargo.toml"
          || rel == "src"
          || lib.hasPrefix "src/" rel
          || rel == "tests"
          || rel == "tests/vectors"
          || rel == "tests/vectors/executor-lifecycle"
          || lib.hasPrefix "tests/vectors/executor-lifecycle/" rel
          || rel == "extensions"
          || rel == "extensions/executor"
          # The lifecycle tests read the shared wire vectors with include_str!.
          || rel == "tests"
          || rel == "tests/vectors"
          || rel == "tests/vectors/executor-lifecycle"
          || lib.hasPrefix "tests/vectors/executor-lifecycle/" rel
          || (
            lib.hasPrefix "extensions/executor/" rel
            && baseNameOf path != "target"
            && baseNameOf path != ".artifacts"
          );
      };
      args = {
        pname = "xmsg-executor-contracts";
        version = "0.1.0";
        inherit src;
        strictDeps = true;
        CARGO_PROFILE = "dev";
        cargoExtraArgs = "--manifest-path extensions/executor/Cargo.toml --locked";
        cargoVendorDir = craneLib.vendorCargoDeps { cargoLock = ../../extensions/executor/Cargo.lock; };
      };
      cargoArtifacts = craneLib.buildDepsOnly (
        args
        // {
          preConfigure = "cp ${../../extensions/executor/Cargo.lock} extensions/executor/Cargo.lock";
        }
      );
    in
    {
      checks.executor-contracts =
        (craneLib.cargoTest (
          args
          // {
            inherit cargoArtifacts;
            passthru.compactFixture = craneLib.mkCargoDerivation (
              args
              // {
                inherit cargoArtifacts;
                pname = "xmsg-compact-fixture";
                nativeBuildInputs = [ pkgs.jq ];
                buildPhaseCargoCommand = ''
                  cargoWithProfile test --locked --manifest-path extensions/executor/Cargo.toml --lib --no-run --message-format=json-render-diagnostics > built.json
                '';
                installPhaseCommand = ''
                  executable=$(jq -ser '[.[] | select(.executable != null) | .executable] | if length == 1 then first else error("executor fixture count") end' built.json)
                  install -Dm755 "$executable" "$out/bin/compact-fixture"
                '';
              }
            );
            nativeBuildInputs = [
              pkgs.python3
              pkgs.git
              # The multiplexer cases launch a fake TUI into tmux/herdr; here they must run, not skip.
              pkgs.tmux
              pkgs.herdr
              pkgs.clippy
              pkgs.rustfmt
            ];
          }
        )).overrideAttrs
          {
            checkPhase = ''
              runHook preCheck
              set -o pipefail
              export XMSG_EXECUTOR_FIXTURE_DAEMON="${
                inputs.xmsg.packages.${pkgs.stdenv.hostPlatform.system}.default
              }/bin/xmsg"
              export XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256="$(sha256sum "$XMSG_EXECUTOR_FIXTURE_DAEMON" | cut -d' ' -f1)"
              export XMSG_EXECUTOR_FIXTURE_PYTHON="${pkgs.python3}/bin/python3"
              export XMSG_EXECUTOR_REQUIRE_TMUX=1
              export XMSG_EXECUTOR_REQUIRE_HERDR=1
              "$XMSG_EXECUTOR_FIXTURE_DAEMON" --version
              "$XMSG_EXECUTOR_FIXTURE_PYTHON" --version
              source extensions/executor/scripts/capture.sh
              python3 extensions/executor/scripts/test_capture.py
              if [ "$(ulimit -n)" -lt 4096 ] 2>/dev/null; then ulimit -n 4096 2>/dev/null || true; fi
              run_captured executor-list cargoWithProfile test --manifest-path extensions/executor/Cargo.toml --locked -- --list
              run_captured executor-tests cargoWithProfile test --manifest-path extensions/executor/Cargo.toml --locked --lib --bins --test contracts --test control_unavailable --test demo_program --test policy_revision_restart -- --test-threads=4
              run_captured --append executor-tests cargoWithProfile test --manifest-path extensions/executor/Cargo.toml --locked --doc
              run_captured --append executor-tests cargoWithProfile test --manifest-path extensions/executor/Cargo.toml --locked --test multiplexer -- --test-threads=4
              python3 extensions/executor/scripts/census.py --self-test
              python3 extensions/executor/scripts/census.py \
                --inventory extensions/executor/fixtures/test-inventory.json \
                --listing executor-list.log --results executor-tests.log \
                --platform ${
                  if pkgs.stdenv.hostPlatform.isDarwin then "darwin" else "linux"
                } --output executor-census.json
              cargoWithProfile clippy --manifest-path extensions/executor/Cargo.toml --all-targets --locked -- -D warnings
              cargo fmt --manifest-path extensions/executor/Cargo.toml -- --check
              runHook postCheck
            '';
            installPhase = ''
              mkdir -p "$out"
              cp executor-list.log executor-list.stderr.log executor-tests.log executor-tests.stderr.log executor-census.json "$out/"
            '';
          };
    };
}
