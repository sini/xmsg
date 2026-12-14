{ inputs, ... }:
{
  perSystem =
    { pkgs, system, ... }:
    let
      # Match the Preact release whose runtime is vendored by mc-next.
      preact = pkgs.fetchurl {
        url = "https://registry.npmjs.org/preact/-/preact-10.29.8.tgz";
        hash = "sha256-sYywpFfz1Dx7swORp0refRPgO8bneRXgYccMD+ESMpk=";
      };
    in
    {
      checks.mission-control-types =
        pkgs.runCommand "xmsg-mission-control-types"
          {
            nativeBuildInputs = [ pkgs.typescript ];
            src = inputs.xmsg.packages.${system}.default.src;
          }
          ''
            cp -R "$src/web" web
            chmod -R u+w web
            mkdir -p web/node_modules/preact
            tar -xzf ${preact} --strip-components=1 -C web/node_modules/preact
            tsc -p web/tsconfig.json
            touch "$out"
          '';
    };
}
