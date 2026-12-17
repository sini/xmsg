{ inputs, lib, ... }:
{
  perSystem =
    { pkgs, system, ... }:
    let
      package = inputs.xmsg.packages.${system}.default;
      py = pkgs.python3.withPackages (ps: [
        (
          assert lib.assertMsg (ps.playwright.version == "1.63.0")
            "Revalidate the private driver EOF hook in mc_next_browser.py and the lifecycle controls before updating Playwright.";
          ps.playwright
        )
      ]);
      # Safari's engine for the cross-site session handoff; headless WPE needs a software EGL.
      webkit = pkgs.playwright-driver.browsers.override {
        withChromium = false;
        withChromiumHeadlessShell = false;
        withFirefox = false;
        withWebkit = true;
      };
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        mission-control-browser =
          pkgs.runCommand "xmsg-mission-control-browser"
            {
              nativeBuildInputs = [
                pkgs.nodejs
                pkgs.esbuild
                py
                pkgs.chromium
                pkgs.openssl
              ];
              src = package.src;
              FONTCONFIG_FILE = import ./_mc-browser-fonts.nix pkgs;
            }
            ''
              set -euo pipefail
              export HOME="$TMPDIR/browser-home"
              export XDG_CONFIG_HOME="$TMPDIR/browser-config"
              export XDG_CACHE_HOME="$TMPDIR/browser-cache"
              mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$out"
              cd "$src"
              node web/mc-roster/build.mjs --check | tee "$out/bundle-freshness.log"
              node web/mc-next/build.mjs --check | tee "$out/mc-next-bundle-freshness.log"
              node --experimental-strip-types --test tests/mc_roster_unit.mjs | tee "$out/mc-roster-unit.log"
              python3 tests/browser_run.py tests/tmjs_web_roster_browser.py \
                --assets-dir assets/mc-roster \
                --chromium "${lib.getExe pkgs.chromium}" | tee "$out/mission-control-browser.log"
              python3 tests/browser_run.py tests/mc_conversations_browser.py \
                --assets-dir assets/mc-roster \
                --chromium "${lib.getExe pkgs.chromium}" | tee "$out/mc-conversations-browser.log"
              python3 tests/browser_run.py tests/mc_conversations_browser.py --mutants \
                --assets-dir assets/mc-roster \
                --chromium "${lib.getExe pkgs.chromium}" | tee "$out/mc-conversations-mutants.log"
              python3 tests/browser_run.py tests/mc_workspace_browser.py \
                --assets-dir assets/mc-roster \
                --chromium "${lib.getExe pkgs.chromium}" | tee "$out/mc-workspace-browser.log"
              python3 tests/browser_run.py tests/tmjs_wr8b_live_acceptance.py \
                --xmsg-bin "${package}/bin/xmsg" \
                --assets-dir assets/mc-roster \
                --chromium "${lib.getExe pkgs.chromium}" | tee "$out/tmjs-wr8b-live-acceptance.log"
              python3 tests/mc_next_lifecycle.py "${lib.getExe pkgs.chromium}" | tee "$out/mc-next-lifecycle.log"
              python3 tests/mc_next_browser.py \
                --chromium "${lib.getExe pkgs.chromium}" | tee "$out/mc-next-browser.log"
              python3 tests/mc_next_browser.py --mutants \
                --chromium "${lib.getExe pkgs.chromium}" | tee "$out/mc-next-mutants.log"
              PLAYWRIGHT_BROWSERS_PATH="${webkit}" \
                __EGL_VENDOR_LIBRARY_FILENAMES="${pkgs.mesa}/share/glvnd/egl_vendor.d/50_mesa.json" \
                LIBGL_ALWAYS_SOFTWARE=1 \
                LD_LIBRARY_PATH="${pkgs.mesa}/lib:${pkgs.libglvnd}/lib" \
                python3 tests/browser_run.py tests/tmjs_wr8b_live_acceptance.py \
                --xmsg-bin "${package}/bin/xmsg" \
                --assets-dir assets/mc-roster \
                --engine webkit | tee "$out/tmjs-wr8b-webkit-handoff.log"
              PLAYWRIGHT_BROWSERS_PATH="${webkit}" \
                __EGL_VENDOR_LIBRARY_FILENAMES="${pkgs.mesa}/share/glvnd/egl_vendor.d/50_mesa.json" \
                LIBGL_ALWAYS_SOFTWARE=1 \
                LD_LIBRARY_PATH="${pkgs.mesa}/lib:${pkgs.libglvnd}/lib" \
                python3 tests/mc_next_browser.py --engine webkit | tee "$out/mc-next-webkit-ipad.log"
            '';
      };
    };
}
