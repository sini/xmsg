{
  system ? builtins.currentSystem,
}:
let
  pin = (builtins.fromJSON (builtins.readFile ../flake.lock)).nodes.nixpkgs.locked;
  pkgs =
    import
      (builtins.fetchTarball {
        inherit (pin) url;
        sha256 = pin.narHash;
      })
      {
        inherit system;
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
        schemas=(xmsg/*/v*/*.proto)
        protoc -I. --prost_out="$out/rust" --es_out="$out/ts" --es_opt=target=ts "''${schemas[@]}"
        rustfmt --edition 2021 "$out"/rust/xmsg/*/v*/*.rs
        python -m grpc_tools.protoc -I. --python_out="$out/python" --grpc_python_out="$out/python" "''${schemas[@]}"
      '';
in
{
  inherit generated python;
  inherit (pkgs) protobuf;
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
        python -m grpc_tools.protoc -I${./client} --python_out=. labels_v1.proto
        PYTHONPATH="$PWD:$PYTHONPATH" python ${./client}/labels.py
        python ${./client}/fixture.py
        python ${./client}/controls.py
        python ${./client}/compaction.py
        python ${./client}/compact_roundtrip.py --wire-only
        python ${./client}/decisions.py
        python ${./client}/link_controls.py
        python ${./client}/transcripts.py
        python ${./client}/observe_export.py
        touch "$out"
      '';
}
