{
  rustVersion,
  withClippy ? false,
}:
let
  repo = builtins.getFlake (toString ../.);
  rustOverlay = builtins.getFlake "github:oxalica/rust-overlay/592e5dedf04f0eaff1ed0f01ce5db7407d9fc7be";
  pkgs = import repo.inputs.nixpkgs {
    system = builtins.currentSystem;
    overlays = [ rustOverlay.overlays.default ];
  };
  version =
    if builtins.match "[0-9]+\\.[0-9]+" rustVersion != null then "${rustVersion}.0" else rustVersion;
in
pkgs.mkShell {
  packages = [
    (pkgs.rust-bin.stable.${version}.minimal.override {
      extensions = pkgs.lib.optionals withClippy [
        "clippy"
        "rustfmt"
      ];
    })
    pkgs.pkg-config
  ];
}
