# Shared helpers for homeManagerModules.xmsg and nixosModules.xmsg.
{ lib }:
let
  inherit (lib) mkOption types;

  validAddress =
    addr:
    if addr == null then
      false
    else
      let
        mV6Raw = builtins.match "^\\[([^/]+)]:([0-9]{1,5})$" addr;
        mV6 = if mV6Raw != null && !(lib.hasInfix "]" (builtins.elemAt mV6Raw 0)) then mV6Raw else null;
        mHost = builtins.match "^([^:@/]+):([0-9]{1,5})$" addr;
        portStr =
          if mV6 != null then
            builtins.elemAt mV6 1
          else if mHost != null then
            builtins.elemAt mHost 1
          else
            null;
        port = if portStr != null then lib.toIntBase10 portStr else 0;
      in
      portStr != null && !(lib.hasPrefix "0" portStr) && port >= 1 && port <= 65535;

  peerType = types.submodule {
    options = {
      address = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "The peer's federation endpoint, `host:port`. Omit it for a leaf, a peer reached through the default route, or an exact-identity peer (a pin, or a CA entry with one identity) that an enabled discovery source finds; the loader refuses any other omission.";
      };
      grpcAddress = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Direct Teams gRPC endpoint, host:port. Omit to keep Teams unavailable for this peer.";
      };
      pin = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "The peer's SPKI pin, `sha256:<hex>`. Exactly one of `pin`, `pinFromCert` and `ca`.";
      };
      pinFromCert = mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "A PEM certificate whose SPKI SHA-256 becomes the entry's `pin`, computed at build time.";
      };
      ca = mkOption {
        type = types.nullOr (types.either types.path types.str);
        default = null;
        description = "PEM trust anchor bundle. A path is copied to the store; a string is a runtime path. Needs `identities`.";
      };
      identities = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
        description = "The peer certificate's URI SAN (exactly one). Required with `ca`.";
      };
      allow = mkOption {
        type = types.listOf (
          types.enum [
            "send"
            "reply"
            "list"
            "forward"
            "relayed"
            "relay"
            "observe"
            "executor_observe"
            "execute"
            "approve"
            "live_view"
            "pane"
          ]
        );
        default = [ ];
        description = "Operations the peer may perform here, as the loader reads them (src/fed.rs): on a hub, `forward` relays the peer's sends; on a recipient, `relayed` (or `relay`) accepts what the peer relays (README 7.7); `observe` allows fleet observation reads. `executor_observe`, `execute`, `approve`, `live_view` and `pane` let a collector reach this node's executor (planned; only `executor_observe` is forwarded so far); each requires `observe`.";
      };
      observeLabels = mkOption {
        type = types.bool;
        default = false;
        description = "Include observed session labels in `observe` responses; requires `\"observe\"` in `allow` (src/fed.rs).";
      };
      observeTranscript = mkOption {
        type = types.bool;
        default = false;
        description = "Allow harness transcript reads (Mission Control reply text); requires `\"observe\"` in `allow` (src/fed.rs).";
      };
      observePublicOverrides = mkOption {
        type = types.bool;
        default = false;
        description = "Allow Mission Control public-selection overrides (`POST /fed/v2/observe/public-override`); requires `\"observe\"` in `allow` (src/fed.rs).";
      };
      observePublic = mkOption {
        type = types.bool;
        default = false;
        description = "Allow public-record reads over federation (`observe_public`); requires `\"observe\"` in `allow` (src/fed.rs).";
      };
      from = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
        description = "Source CIDR blocks the peer may connect from.";
      };
      leaf = mkOption {
        type = types.bool;
        default = false;
        description = "The peer is a leaf: sends to it are queued for it to collect, never pushed.";
      };
      principals = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Sender filters: a service name, an instance ID, or `anon:<from>`.";
      };
      targets = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
        description = "Local targets the peer may reach: a service name or an instance ID. Null admits every target.";
      };
      dial = mkOption {
        type = types.nullOr (types.enum [ "outbound" ]);
        default = null;
        description = "`outbound`: this node dials the peer and holds the link open (README 7.6).";
      };
      defaultRoute = mkOption {
        type = types.bool;
        default = false;
        description = "Route outbound sends for unknown nodes through this peer (the leaf's one hub, src/fed.rs).";
      };
      route = mkOption {
        type = types.nullOr (
          types.submodule {
            options = {
              members = mkOption {
                type = types.listOf types.str;
                description = "Canonical node names reached through this peer, the designated hub.";
              };
              allow = mkOption {
                type = types.listOf (
                  types.enum [
                    "send"
                    "reply"
                    "list"
                  ]
                );
                default = [ ];
                description = "What a member may do here through the hub (send, reply, list); empty denies.";
              };
              principals = mkOption {
                type = types.listOf types.str;
                default = [ ];
                description = "Sender filters for routed messages, as `principals`.";
              };
              targets = mkOption {
                type = types.nullOr (types.listOf types.str);
                default = null;
                description = "Local targets a routed sender may reach, as `targets`.";
              };
            };
          }
        );
        default = null;
        description = "Transparent routing: this peer is the designated hub, and a message it relays from a member is admitted by this policy for its original sender (at most one entry).";
      };
      routed = mkOption {
        type = types.bool;
        default = false;
        description = "On a hub: relay this peer's sends to other routed peers, and theirs to it.";
      };
    };
  };

  renderPeer =
    _: p:
    lib.filterAttrs (_: v: v != null) {
      inherit (p)
        address
        pin
        identities
        allow
        from
        targets
        dial
        ;
      ca = if p.ca == null then null else "${p.ca}";
      grpc_address = p.grpcAddress or null;
    }
    // lib.optionalAttrs p.leaf { leaf = true; }
    // lib.optionalAttrs p.observeLabels { observe_labels = true; }
    // lib.optionalAttrs (p.observeTranscript or false) { observe_transcript = true; }
    // lib.optionalAttrs (p.observePublicOverrides or false) { observe_public_overrides = true; }
    // lib.optionalAttrs (p.observePublic or false) { observe_public = true; }
    // lib.optionalAttrs p.defaultRoute { default_route = true; }
    // lib.optionalAttrs (p.route or null != null) {
      route = {
        inherit (p.route) members allow;
      }
      // lib.optionalAttrs (p.route.principals != [ ]) { inherit (p.route) principals; }
      // lib.optionalAttrs (p.route.targets != null) { inherit (p.route) targets; };
    }
    // lib.optionalAttrs (p.routed or false) { routed = true; }
    // lib.optionalAttrs (p.principals != [ ]) { inherit (p) principals; };

  mkPeersFileWithReverseObserve =
    pkgs: peers: reverseObserve:
    let
      renderedPeers = lib.mapAttrs renderPeer peers;
      peersJson = builtins.toJSON (
        if reverseObserve == null then
          renderedPeers
        else
          {
            peers = renderedPeers;
            reverse_observe = reverseObserve;
          }
      );
      jqPinFilter = if reverseObserve == null then ".[$name].pin = $pin" else ".peers[$name].pin = $pin";
      pinned = lib.filterAttrs (_: p: p.pinFromCert != null) peers;
      peersBase = pkgs.writeText "xmsg-peers.json" peersJson;
    in
    if pinned == { } then
      peersBase
    else
      pkgs.runCommand "xmsg-peers.json"
        {
          nativeBuildInputs = [
            pkgs.jq
            pkgs.openssl
          ];
        }
        ''
          cp ${peersBase} peers.json
          ${lib.concatStrings (
            lib.mapAttrsToList (name: p: ''
              openssl x509 -in ${p.pinFromCert} -pubkey -noout > pub.pem
              openssl pkey -pubin -in pub.pem -outform DER > spki.der
              pin=$(sha256sum spki.der | cut -d' ' -f1)
              jq --arg name ${lib.escapeShellArg name} --arg pin "sha256:$pin" ${lib.escapeShellArg jqPinFilter} peers.json > next.json
              mv next.json peers.json
            '') pinned
          )}
          cp peers.json $out
        '';

  mkPeersFile = pkgs: peers: mkPeersFileWithReverseObserve pkgs peers null;
  peerAssertions =
    prefix: p:
    let
      clauses = [
        {
          ok = (p.grpcAddress or null) == null || (!p.leaf && validAddress p.grpcAddress);
          msg = "grpcAddress must be a direct host:port and cannot be set for a leaf.";
        }
        {
          ok =
            lib.count (x: x != null) [
              p.pin
              p.pinFromCert
              p.ca
            ] == 1;
          msg = "set exactly one of pin, pinFromCert and ca.";
        }
        {
          ok = p.ca == null || p.identities != null;
          msg = "ca needs identities.";
        }
        {
          ok = (p.pin == null && p.pinFromCert == null) || p.identities == null;
          msg = "identities is only valid with ca, not with pin or pinFromCert.";
        }
        {
          ok = p.identities == null || builtins.length p.identities == 1;
          msg = "identities holds exactly one identity.";
        }
        {
          ok = p.from != [ ];
          msg = "from must hold at least one CIDR, or be null.";
        }
        {
          ok = !p.observeLabels || builtins.elem "observe" p.allow;
          msg = "observeLabels requires \"observe\" in allow.";
        }
        {
          ok = !(p.observeTranscript or false) || builtins.elem "observe" p.allow;
          msg = "observeTranscript requires \"observe\" in allow.";
        }
        {
          ok = !(p.observePublicOverrides or false) || builtins.elem "observe" p.allow;
          msg = "observePublicOverrides requires \"observe\" in allow.";
        }
        {
          ok = !(p.observePublic or false) || builtins.elem "observe" p.allow;
          msg = "observePublic requires \"observe\" in allow.";
        }
        {
          ok = !(p.leaf && p.dial != null);
          msg = "leaf and dial cannot both be set.";
        }
      ];
    in
    map (c: {
      assertion = false;
      message = "${prefix}: ${c.msg}";
    }) (builtins.filter (c: !c.ok) clauses);
in
{
  inherit
    validAddress
    peerType
    renderPeer
    mkPeersFile
    mkPeersFileWithReverseObserve
    peerAssertions
    ;
}
