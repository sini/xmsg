{ pkgs, lib }:
let
  lintPython = pkgs.python3.withPackages (ps: [ ps.pyyaml ]);
  entry = pkgs.writeShellScriptBin "ci" ''
    set -eu
    cd "$(git rev-parse --show-toplevel)"
    exec python3 ci/run/ci.py "$@"
  '';
in
{
  devshells.default = {
    env = [
      {
        name = "XMSG_CI_LINT_PYTHON";
        value = "${lintPython}/bin/python3";
      }
      {
        name = "PROTOC";
        value = "${pkgs.protobuf}/bin/protoc";
      }
    ];
    packages =
      with pkgs;
      [
        bash
        coreutils
        diffutils
        findutils
        gawk
        git
        gnugrep
        gnused
        gnutar
        gzip
        jq
        nix
        python3
        shellcheck
        rustc
        cargo
        rustfmt
        clippy
        stdenv.cc
        pkg-config
        protobuf
        tmux
        herdr
        openssl
        actionlint
      ]
      ++ lib.optionals pkgs.stdenv.hostPlatform.isDarwin [ pkgs.libiconv ]
      ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux (
        with pkgs;
        [
          cargo-deny
          util-linux
          iproute2
          nodejs_22
          (writeShellScriptBin "pnpm" ''exec ${nodejs_22}/bin/corepack pnpm "$@"'')
          docker-client
        ]
      );
    # Keep the harness's suite runner available behind the repository command.
    devshell.startup.xmsg-ci.text = ''
      ${lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
        export CI_RUSTUP=${pkgs.rustup}/bin/rustup
        export LIBRARY_PATH="${lib.getLib pkgs.libiconv}/lib''${LIBRARY_PATH:+:$LIBRARY_PATH}"
      ''}
      export XMSG_HARNESS_CI="$(command -v ci)"
      export PATH="${entry}/bin:$PATH"
    '';
  };
}
