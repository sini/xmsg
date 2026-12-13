{ inputs, ... }:
{
  perSystem =
    { pkgs, ... }:
    let
      lib = pkgs.lib;
      craneLib = inputs.crane.mkLib pkgs;
      package = inputs.xmsg.packages.${pkgs.stdenv.hostPlatform.system}.default;
      browserArgs = {
        pname = "xmsg-ordinary-tests";
        version = package.version;
        src = package.src;
        strictDeps = true;
        CARGO_PROFILE = "dev";
      };
      browserFixture =
        (craneLib.cargoTest (
          browserArgs
          // {
            pname = "xmsg-executor-browser-fixture";
            cargoArtifacts = craneLib.buildDepsOnly browserArgs;
            nativeBuildInputs = [ pkgs.python3 ];
          }
        )).overrideAttrs
          {
            checkPhase = ''
              runHook preCheck
              cargoWithProfile test --locked --lib --no-run --message-format=json > browser.jsonl
              runHook postCheck
            '';
            installPhase = ''
              mkdir -p "$out/bin"
              cp "$(python3 ${../checks/lib-test-binary.py} browser.jsonl)" "$out/bin/browser-test"
            '';
          };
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
    in
    {
      checks.executor-contracts =
        (craneLib.cargoTest (
          args
          // {
            cargoArtifacts = craneLib.buildDepsOnly (
              args
              // {
                preConfigure = "cp ${../../extensions/executor/Cargo.lock} extensions/executor/Cargo.lock";
              }
            );
            nativeBuildInputs = [
              pkgs.python3
              pkgs.git
              # The multiplexer cases launch a fake TUI into tmux; here they must run, not skip.
              pkgs.tmux
              pkgs.clippy
              pkgs.rustfmt
            ];
          }
        )).overrideAttrs
          {
            __darwinAllowLocalNetworking = true;
            checkPhase = ''
              runHook preCheck
              set -o pipefail
              export XMSG_EXECUTOR_FIXTURE_DAEMON="${
                inputs.xmsg.packages.${pkgs.stdenv.hostPlatform.system}.default
              }/bin/xmsg"
              export XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256="$(sha256sum "$XMSG_EXECUTOR_FIXTURE_DAEMON" | cut -d' ' -f1)"
              export XMSG_EXECUTOR_FIXTURE_PYTHON="${pkgs.python3}/bin/python3"
              export XMSG_EXECUTOR_REQUIRE_TMUX=1
              "$XMSG_EXECUTOR_FIXTURE_DAEMON" --version
              "$XMSG_EXECUTOR_FIXTURE_PYTHON" --version
              run_captured() {
                local capture_base="$1"
                shift
                local capture_status=0
                "$@" > "$capture_base.log" 2> "$capture_base.stderr.log" || capture_status=$?
                cat "$capture_base.log"
                cat "$capture_base.stderr.log" >&2
                return "$capture_status"
              }
              run_captured executor-list cargoWithProfile test --manifest-path extensions/executor/Cargo.toml --locked -- --list
              run_captured executor-tests cargoWithProfile test --manifest-path extensions/executor/Cargo.toml --locked -- --test-threads=1
              python3 extensions/executor/scripts/census.py --self-test
              python3 extensions/executor/scripts/census.py \
                --inventory extensions/executor/fixtures/test-inventory.json \
                --listing executor-list.log --results executor-tests.log \
                --platform ${
                  if pkgs.stdenv.hostPlatform.isDarwin then "darwin" else "linux"
                } --output executor-census.json
              cargoWithProfile test --manifest-path extensions/executor/Cargo.toml --locked \
                --lib --no-run --message-format=json > executor-lib.jsonl
              XMSG_EXECUTOR_LIB_TEST_BIN="$(python3 ${../checks/lib-test-binary.py} executor-lib.jsonl)"
              export XMSG_EXECUTOR_LIB_TEST_BIN
              run_captured direct-browser-stop ${browserFixture}/bin/browser-test --ignored \
                scoped_browser_stop_reaches_the_real_executor_grant
              grep -F "test result: ok. 1 passed; 0 failed;" direct-browser-stop.log
              cargoWithProfile clippy --manifest-path extensions/executor/Cargo.toml --all-targets --locked -- -D warnings
              cargo fmt --manifest-path extensions/executor/Cargo.toml -- --check
              runHook postCheck
            '';
            installPhase = ''
              mkdir -p "$out"
              cp executor-list.log executor-list.stderr.log executor-tests.log executor-tests.stderr.log \
                executor-census.json direct-browser-stop.log direct-browser-stop.stderr.log "$out/"
            '';
          };
    };
}
