# Use the same font families even when a builder exposes a host font directory.
pkgs:
let
  alias = family: preferred: ''
    <alias binding="strong">
      <family>${family}</family>
      <prefer><family>${preferred}</family></prefer>
    </alias>
  '';
in
pkgs.writeText "mc-browser-fonts.conf" ''
  <?xml version="1.0"?>
  <!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
  <fontconfig>
    <dir>${pkgs.inter}/share/fonts</dir>
    <dir>${pkgs.dejavu_fonts}/share/fonts</dir>
    <cachedir prefix="xdg">fontconfig</cachedir>
    ${alias "system-ui" "Inter"}
    ${alias "sans-serif" "DejaVu Sans"}
    ${alias "serif" "DejaVu Serif"}
    ${alias "monospace" "DejaVu Sans Mono"}
  </fontconfig>
''
