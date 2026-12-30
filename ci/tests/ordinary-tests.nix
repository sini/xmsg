{ inputs, ... }:
{
  perSystem =
    {
      pkgs,
      system,
      config,
      ...
    }:
    let
      craneLib = inputs.crane.mkLib pkgs;
      package = inputs.xmsg.packages.${system}.default;
      args = {
        pname = "xmsg-ordinary-tests";
        version = package.version;
        src = package.src;
        strictDeps = true;
        CARGO_PROFILE = "dev";
        __darwinAllowLocalNetworking = true;
      };
      artifacts = craneLib.buildDepsOnly args;
      linux = pkgs.stdenv.hostPlatform.isLinux;
      reader = pkgs.python3.withPackages (ps: [
        ps.grpcio
        ps.grpcio-tools
        ps.protobuf
      ]);
    in
    {
      checks.tests =
        (craneLib.cargoTest (
          args
          // {
            cargoArtifacts = artifacts;
            XMSG_EXECUTOR_BIN = "${inputs.xmsg.packages.${system}.xmsg-executor}/bin/xmsg-executor";
            XMSG_REQUIRE_EXECUTOR = "1";
            XMSG_EXECUTOR_REQUIRE_TMUX = "1";
            XMSG_EXECUTOR_REQUIRE_HERDR = "1";
            nativeBuildInputs =
              if linux then
                [
                  reader
                  pkgs.protobuf
                  pkgs.git
                  pkgs.tmux
                  pkgs.herdr
                ]
              else
                [
                  pkgs.python3
                  pkgs.git
                  pkgs.tmux
                  pkgs.herdr
                ];
          }
        )).overrideAttrs
          {
            checkPhase = ''
              runHook preCheck
              set -o pipefail
              ${pkgs.lib.optionalString linux ''
                (
                  export PYTHONPATH="$TMPDIR/bindings" XMSG_READ_PYTHON="${reader}/bin/python"
                  export XMSG_COMPACT_FIXTURE="${config.checks.executor-contracts.compactFixture}/bin/compact-fixture"
                  export XMSG_COMPACT_CLIENT="${../../proto/client/compact_roundtrip.py}"
                  mkdir -p "$PYTHONPATH"
                  python3 -m grpc_tools.protoc -Iproto --python_out="$PYTHONPATH" --grpc_python_out="$PYTHONPATH" proto/xmsg/*/v1/*.proto
                  python3 ${../checks/contract-tests.py} ${../contract-tests.json} | tee contract-tests.log
                )
              ''}
              cargoWithProfile test --locked --color never 2>&1 | tee ordinary-tests.log
              python3 ${../checks/ordinary-counts.py} \
                --expected ${../ordinary-counts.json} \
                --platform ${if pkgs.stdenv.hostPlatform.isDarwin then "darwin" else "linux"} \
                ordinary-tests.log
              runHook postCheck
            '';
            installPhase = ''
              mkdir -p "$out"
              cp ordinary-tests.log ${pkgs.lib.optionalString linux "contract-tests.log"} "$out/"
            '';
          };
      checks.ordinary-counts =
        pkgs.runCommand "xmsg-ordinary-count-controls"
          {
            nativeBuildInputs = [ pkgs.python3 ];
          }
          ''
            cp ${../checks/ordinary-counts.py} ordinary-counts.py
            cp ${../checks/ordinary-counts-tests.py} ordinary-counts-tests.py
            python3 ordinary-counts-tests.py
            python3 ordinary-counts.py --expected ${../ordinary-counts.json} --cargo-toml ${../../Cargo.toml}
            touch "$out"
          '';
    };
}
