# The fontconfig file both headless-Chromium gates (collector-browser, mission-control-browser) run
# with, as FONTCONFIG_FILE.
#
# The nix build sandbox has no fontconfig configuration and no fonts. Chromium then runs on
# fontconfig's fallback config and an empty family list, and its browser UI thread intermittently
# segfaults inside fontconfig (FcConfigSubstituteWithPat -> FamilyTableAdd -> FcStrHashIgnoreCase)
# while laying out tab text for a new page. A real config with one font package removes that path.
# import-tree skips `_`-prefixed files, so this is a plain helper that both gates import.
pkgs: pkgs.makeFontsConf { fontDirectories = [ pkgs.dejavu_fonts ]; }
