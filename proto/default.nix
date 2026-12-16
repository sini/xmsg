let
  pin = (builtins.fromJSON (builtins.readFile ../flake.lock)).nodes.nixpkgs.locked;
  pkgs =
    import
      (builtins.fetchTarball {
        inherit (pin) url;
        sha256 = pin.narHash;
      })
      {
        config = { };
        overlays = [ ];
      };
  python = pkgs.python3.withPackages (ps: [
    ps.grpcio
    ps.grpcio-tools
    ps.protobuf
  ]);
  generated =
    pkgs.runCommand "history-bindings"
      {
        nativeBuildInputs = with pkgs; [
          protobuf
          protoc-gen-prost
          protoc-gen-es
          rustfmt
          python
        ];
      }
      ''
        mkdir -p "$out"/{rust,ts,python}
        # Use a stable import root across store paths.
        mkdir "$TMPDIR/schema"
        cd "$TMPDIR/schema"
        ln -s ${./xmsg} xmsg
        schema=xmsg/history/v1/history.proto
        protoc -I. --prost_out="$out/rust" --es_out="$out/ts" --es_opt=target=ts "$schema"
        rustfmt --edition 2021 "$out"/rust/xmsg/history/v1/xmsg.history.v1.rs
        python -m grpc_tools.protoc -I. --python_out="$out/python" --grpc_python_out="$out/python" "$schema"
      '';
in
{
  inherit generated;
  check =
    pkgs.runCommand "history-conformance"
      {
        nativeBuildInputs = [ python ];
        __darwinAllowLocalNetworking = true;
      }
      ''
        mkdir expected
        cp -r ${generated}/{rust,ts} expected/
        diff -ru expected ${./generated}
        export PYTHONPATH=${generated}/python
        python ${./client}/fixture.py
        touch "$out"
      '';
}
