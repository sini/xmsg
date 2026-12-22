{
  description = "xmsg: Fast, lightweight local HTTP bridge into live agent sessions";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz";
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      # Bound here rather than read through `self`, so the modules' default package resolves
      # when ci/flake.nix applies these outputs with its own `self`.
      packages = forAllSystems (
        pkgs:
        let
          craneLib = crane.mkLib pkgs;
          src = nixpkgs.lib.cleanSourceWith {
            src = ./.;
            filter =
              path: type:
              let
                base = baseNameOf path;
                relative = nixpkgs.lib.removePrefix ((toString ./.) + "/") (toString path);
              in
              (if nixpkgs.lib.hasPrefix "ci/" relative then relative == "ci/xmsg-pin.toml" else true)
              && relative != "extensions/executor"
              && !(nixpkgs.lib.hasPrefix "extensions/executor/" relative)
              && !(
                base == "nix"
                || base == "docs"
                || base == "packaging"
                || base == ".github"
                || base == "README.md"
                || base == "AGENTS.md"
                || base == "TODO.md"
                || base == "LICENSE"
                || nixpkgs.lib.hasSuffix ".nix" base
              );
          };
          commonArgs = {
            pname = "xmsg";
            version = "0.1.0";
            inherit src;
            strictDeps = true;
            CARGO_PROFILE = "release";
            # The tests bind loopback sockets, which the darwin sandbox refuses.
            __darwinAllowLocalNetworking = true;
          };
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
          # The executor is its own package with its own lock; it needs only the xmsg client
          # library beside it.
          executorArgs = {
            pname = "xmsg-executor";
            version = "0.1.0";
            src = nixpkgs.lib.cleanSourceWith {
              src = ./.;
              filter =
                path: type:
                let
                  relative = nixpkgs.lib.removePrefix ((toString ./.) + "/") (toString path);
                in
                relative == "Cargo.toml"
                || relative == "src"
                || nixpkgs.lib.hasPrefix "src/" relative
                || relative == "extensions"
                || relative == "extensions/executor"
                || (
                  nixpkgs.lib.hasPrefix "extensions/executor/" relative
                  && baseNameOf path != "target"
                  && baseNameOf path != ".artifacts"
                );
            };
            strictDeps = true;
            CARGO_PROFILE = "release";
            cargoExtraArgs = "--manifest-path extensions/executor/Cargo.toml --locked";
            cargoVendorDir = craneLib.vendorCargoDeps { cargoLock = ./extensions/executor/Cargo.lock; };
          };
        in
        {
          inherit cargoArtifacts;

          xmsg-executor = craneLib.buildPackage (
            executorArgs
            // {
              cargoArtifacts = craneLib.buildDepsOnly (
                executorArgs
                // {
                  preConfigure = "cp ${./extensions/executor/Cargo.lock} extensions/executor/Cargo.lock";
                }
              );
              # The suite needs a scratch xmsg daemon; it runs as the executor-contracts check.
              doCheck = false;
              # The install hook reads cargo metadata, which must resolve the executor's own lock,
              # so it runs from the executor's directory instead of the source root.
              doNotPostBuildInstallCargoBinaries = true;
              installPhaseCommand = ''
                log="$(realpath "$cargoBuildLog")"
                (cd extensions/executor && installFromCargoBuildLog "$out" "$log")
              '';
              meta = {
                description = "Optional executor that runs supervised agent teammates for xmsg";
                mainProgram = "xmsg-executor";
                license = nixpkgs.lib.licenses.mit;
              };
            }
          );

          default = craneLib.buildPackage (
            commonArgs
            // {
              inherit cargoArtifacts;
              doCheck = false;
              XMSG_BUILD_REVISION = self.rev or self.dirtyRev or "unknown";
              meta = {
                description = "Fast, lightweight local HTTP bridge into live agent sessions";
                mainProgram = "xmsg";
                license = nixpkgs.lib.licenses.mit;
              };
            }
          );

          image = pkgs.dockerTools.buildLayeredImage {
            name = "ghcr.io/sini/xmsg";
            tag = "latest";
            contents = [
              pkgs.cacert
              self.packages.${pkgs.system}.default
            ];
            extraCommands = ''
              mkdir -p -m 1777 tmp
              mkdir -p -m 0755 var/lib/xmsg
            '';
            config = {
              User = "10001:10001";
              Entrypoint = [ "${self.packages.${pkgs.system}.default}/bin/xmsg" ];
              Cmd = [ "serve" ];
              WorkingDir = "/var/lib/xmsg";
              Env = [
                "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
              ];
            };
          };
        }
      );
    in
    let
      fleetLib = import ./nix/modules/_fleet.nix { inherit (nixpkgs) lib; };
      hmModule = import ./nix/modules/home-manager.nix { inherit packages; };
      nxModule = import ./nix/modules/nixos.nix { inherit packages; };
    in
    {
      inherit packages;

      lib.fleet = fleetLib;

      homeManagerModules = rec {
        xmsg = hmModule;
        default = xmsg;
      };

      nixosModules = rec {
        xmsg = nxModule;
        default = xmsg;
      };

      checks = forAllSystems (
        pkgs:
        {
          fleet = import ./nix/tests/fleet {
            inherit pkgs;
            lib = nixpkgs.lib;
            fleet = fleetLib;
            homeManagerModule = hmModule;
            nixosModule = nxModule;
          };
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          image =
            pkgs.runCommand "check-image-oracle"
              {
                nativeBuildInputs = [ pkgs.python3 ];
              }
              ''
                python3 ${./nix/check_image.py} ${self.packages.${pkgs.system}.image}
                touch $out
              '';
          nixos-instances = import ./nix/test-instances.nix {
            inherit pkgs;
            nixosModule = self.nixosModules.xmsg;
            package = packages.${pkgs.stdenv.hostPlatform.system}.default;
          };
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          PROTOC = "${pkgs.protobuf}/bin/protoc";
          packages = [
            pkgs.bash
            pkgs.cargo
            pkgs.clippy
            pkgs.coreutils
            pkgs.git
            pkgs.protobuf
            pkgs.python3
            pkgs.rust-analyzer
            pkgs.rustc
            pkgs.rustfmt
          ];
        };
      });
    };
}
