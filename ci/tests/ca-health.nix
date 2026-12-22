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
      package = inputs.xmsg.packages.${system}.default;
    in
    {
      checks.ca-health = package.overrideAttrs {
        pname = "xmsg-ca-health-source-faults";
        CARGO_PROFILE = "dev";
        cargoArtifacts = config.checks.tests.cargoArtifacts;
        doNotPostBuildInstallCargoBinaries = true;
        doCheck = true;
        preCheck = "";
        nativeBuildInputs = (package.nativeBuildInputs or [ ]) ++ [ pkgs.python3 ];
        buildPhase = ''
          runHook preBuild
          export CARGO_TARGET_DIR="''${CARGO_TARGET_DIR:-$PWD/target}"
          export CARGO_INCREMENTAL=1
          export CARGO_BUILD_JOBS="''${CARGO_BUILD_JOBS:-4}"
          cargo test --locked --color never --lib --no-run --message-format=json > baseline-build.json
          runHook postBuild
        '';
        checkPhase = ''
          runHook preCheck
          set -o pipefail
          export CARGO_TARGET_DIR="''${CARGO_TARGET_DIR:-$PWD/target}"
          export CARGO_INCREMENTAL=1
          export CARGO_BUILD_JOBS="''${CARGO_BUILD_JOBS:-4}"
          python3 scripts/ca-health-mutants.py --in-place --baseline-build-log baseline-build.json --mutant-timeout 1200 | tee ca-health-mutants.log
          runHook postCheck
        '';
        installPhase = ''
          mkdir -p "$out"
          cp ca-health-mutants.log "$out/"
          cp -r .artifacts/ca-health-mutants "$out/mutants"
        '';
      };
    };
}
