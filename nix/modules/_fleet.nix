# Pure fleet topology library (`lib.fleet`) — U1.
{ lib }:
let
  inherit (lib) mkOption types;
  xmsgLib = import ./_lib.nix { inherit lib; };

  # Peer rights that forward to the node's executor; each requires observe (src/fed.rs).
  executorRights = [
    "executor_observe"
    "execute"
    "approve"
    "live_view"
    "pane"
  ];

  # One list is both the option type and the render order, so no accepted op is dropped.
  allowEnumType = types.enum allowOrder;

  allowOrder = [
    "send"
    "reply"
    "list"
    "forward"
    "relayed"
    "relay"
    "observe"
  ]
  ++ executorRights;

  retiredPrefixes = [
    "svc:"
    "session:"
    "claude:"
    "agy:"
    "pi:"
    "http:"
  ];

  userOf = name: builtins.head (lib.splitString "." name);

  ownerOf =
    fleet: name:
    let
      n = fleet.nodes.${name};
    in
    if n.owner != null then n.owner else userOf name;

  # A leaf's observation hub: its relay's hub, else its `observeHub`; null when it has neither.
  leafHubOf =
    fleet: l:
    if builtins.hasAttr l fleet.relays then fleet.relays.${l}.via else fleet.nodes.${l}.observeHub;

  defaultIdentityFor =
    fleet: name: n:
    let
      td = if n.trustDomain != null then n.trustDomain else fleet.trustDomain;
      parts = lib.splitString "." name;
      first = builtins.head parts;
      second = lib.concatStringsSep "." (builtins.tail parts);
    in
    if n.kind == "collector" then
      "spiffe://${td}/host/collector/user/${first}"
    else if n.kind == "leaf" then
      "spiffe://${td}/ns/${second}/sa/${first}"
    else
      "spiffe://${td}/host/${second}/user/${first}";

  identityOf =
    fleet: name:
    let
      n = fleet.nodes.${name};
    in
    if n.identity != null then n.identity else defaultIdentityFor fleet name n;

  deriveNameFromUri =
    uri:
    let
      mHost = builtins.match "^spiffe://[^/]+/host/([^/]+)/user/([^/]+)$" uri;
      mNs = builtins.match "^spiffe://[^/]+/ns/([^/]+)/sa/([^/]+)$" uri;
    in
    if mHost != null then
      let
        host = builtins.elemAt mHost 0;
        user = builtins.elemAt mHost 1;
      in
      if host == "" || user == "" || lib.hasInfix "." host || lib.hasInfix "." user then
        null
      else
        "${user}.${host}"
    else if mNs != null then
      let
        ns = builtins.elemAt mNs 0;
        sa = builtins.elemAt mNs 1;
      in
      if ns == "" || sa == "" || lib.hasInfix "." ns || lib.hasInfix "." sa then null else "${sa}.${ns}"
    else
      null;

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

  orderAllow = raw: lib.filter (op: builtins.elem op raw) allowOrder;

  normPolicy = p: {
    allow = orderAllow p.allow;
    targets = if p.targets == null then null else lib.sort builtins.lessThan (lib.unique p.targets);
    principals = lib.sort builtins.lessThan (lib.unique p.principals);
    inherit (p)
      observeLabels
      observeTranscript
      observePublicOverrides
      observePublic
      ;
    mailbox = p.mailbox or false;
  };

  nodeType = types.submodule {
    options = {
      kind = mkOption {
        type = types.enum [
          "node"
          "leaf"
          "collector"
        ];
        default = "node";
      };
      address = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      addresses = mkOption {
        type = types.attrsOf types.str;
        default = { };
      };
      network = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      identity = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      trustDomain = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      ca = mkOption {
        type = types.nullOr (types.either types.path types.str);
        default = null;
      };
      from = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
      };
      listenPort = mkOption {
        type = types.nullOr types.port;
        default = null;
      };
      acceptRelayed = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      owner = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      # A collector's reachable networks, in preference order. null keeps every non-leaf source
      # direct by `addressFor` and derives no node route: the rollout switch.
      networks = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
      };
      # Observation hub for a node the collector cannot reach directly, when `acceptRelayed` cannot serve.
      observeHub = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
    };
  };

  meshType = types.submodule {
    options = {
      members = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      allow = mkOption {
        type = types.listOf allowEnumType;
        default = [ ];
      };
      targets = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
      };
      principals = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      observeLabels = mkOption {
        type = types.bool;
        default = false;
      };
      observeTranscript = mkOption {
        type = types.bool;
        default = false;
      };
      observePublicOverrides = mkOption {
        type = types.bool;
        default = false;
      };
      observePublic = mkOption {
        type = types.bool;
        default = false;
      };
    };
  };

  grantType = types.submodule {
    options = {
      allow = mkOption {
        type = types.listOf allowEnumType;
        default = [ ];
      };
      targets = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
      };
      principals = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      observeLabels = mkOption {
        type = types.bool;
        default = false;
      };
      observeTranscript = mkOption {
        type = types.bool;
        default = false;
      };
      observePublicOverrides = mkOption {
        type = types.bool;
        default = false;
      };
      observePublic = mkOption {
        type = types.bool;
        default = false;
      };
      mailbox = mkOption {
        type = types.bool;
        default = false;
      };
      replace = mkOption {
        type = types.bool;
        default = false;
      };
    };
  };

  relayType = types.submodule {
    options = {
      via = mkOption {
        type = types.str;
      };
      to = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
    };
  };

  # Transparent routing (keyed by hub): every member reaches every other member through
  # the hub, and each recipient admits a routed message by this one policy for its original
  # sender. The hub only relays.
  routeType = types.submodule {
    options = {
      members = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      allow = mkOption {
        type = types.listOf (
          types.enum [
            "send"
            "reply"
            "list"
          ]
        );
        # `list` (routed discovery) is opt-in: it exposes recipient names, and a binary
        # older than routed list refuses it in a peers file.
        default = [
          "send"
          "reply"
        ];
      };
      principals = mkOption {
        type = types.listOf types.str;
        default = [ ];
      };
      targets = mkOption {
        type = types.nullOr (types.listOf types.str);
        default = null;
      };
    };
  };

  fleetType = types.submodule {
    options = {
      trustDomain = mkOption {
        type = types.str;
      };
      ca = mkOption {
        type = types.nullOr (types.either types.path types.str);
        default = null;
      };
      nodes = mkOption {
        type = types.attrsOf nodeType;
        default = { };
      };
      meshes = mkOption {
        type = types.listOf meshType;
        default = [ ];
      };
      grants = mkOption {
        type = types.attrsOf (types.attrsOf grantType);
        default = { };
      };
      relays = mkOption {
        type = types.attrsOf relayType;
        default = { };
      };
      routes = mkOption {
        type = types.attrsOf routeType;
        default = { };
      };
    };
  };

  evalFleet =
    raw:
    (lib.evalModules {
      modules = [
        {
          options.fleet = mkOption { type = fleetType; };
          config.fleet = raw;
        }
      ];
    }).config.fleet;

  effectiveGrant =
    fleet: g: e:
    let
      coveringMeshes = lib.filter (
        m: builtins.elem g m.members && builtins.elem e m.members
      ) fleet.meshes;
      hasExplicit = builtins.hasAttr g fleet.grants && builtins.hasAttr e fleet.grants.${g};
      explicit = fleet.grants.${g}.${e};
      base =
        if hasExplicit && (explicit.replace || coveringMeshes == [ ]) then
          {
            inherit (explicit)
              allow
              targets
              principals
              observeLabels
              observeTranscript
              observePublicOverrides
              observePublic
              mailbox
              ;
          }
        else if coveringMeshes != [ ] then
          let
            m = builtins.head coveringMeshes;
          in
          {
            inherit (m)
              allow
              targets
              principals
              observeLabels
              observeTranscript
              observePublicOverrides
              observePublic
              ;
            mailbox = false;
          }
        else
          null;
      relayForward = builtins.hasAttr e fleet.relays && fleet.relays.${e}.via == g;
      relayRelayed =
        builtins.elem e (fleet.nodes.${g}.acceptRelayed or [ ])
        && lib.any (r: r.via == e && builtins.elem g r.to) (builtins.attrValues fleet.relays);
    in
    if base == null then
      null
    else
      base
      // {
        allow = orderAllow (
          base.allow ++ lib.optional relayForward "forward" ++ lib.optional relayRelayed "relayed"
        );
      };

  showList = xs: "[ ${lib.concatMapStrings (x: "\"${x}\" ") xs}]";

  # One observation route per (node, collector) that grants observe, node-major in sorted name
  # order. `relay` marks a route through `hub`; `error` is an F9b message (networks set only).
  # With the collector's `networks` null no address is read beyond the legacy `addressFor`.
  planOf =
    f:
    let
      nodes = f.nodes;
      names = lib.sort builtins.lessThan (builtins.attrNames nodes);
      collectors = lib.filter (c: nodes.${c}.kind == "collector") names;
      directNet =
        c: n:
        if builtins.hasAttr n nodes then
          lib.findFirst (net: builtins.hasAttr net nodes.${n}.addresses) null nodes.${c}.networks
        else
          null;
      entry =
        n: c:
        let
          cn = nodes.${c};
          nn = nodes.${n};
          isLeaf = nn.kind == "leaf";
          leafHub = leafHubOf f n;
          via =
            hub:
            let
              net = directNet c hub;
            in
            {
              relay = true;
              inherit hub;
              address = if net == null then null else nodes.${hub}.addresses.${net};
            };
          derived =
            if isLeaf then
              let
                r = via leafHub;
              in
              r
              // {
                relay = leafHub != null;
                error =
                  if leafHub == null then
                    "F9b: collector '${c}' cannot reach leaf '${n}': it has no relay hub"
                  else if r.address == null then
                    "F9b: collector '${c}' cannot reach leaf '${n}': its relay hub '${leafHub}' is not directly reachable (collector: ${showList cn.networks}, hub: ${
                      showList (builtins.attrNames nodes.${leafHub}.addresses)
                    })"
                  else
                    null;
              }
            else
              let
                net = directNet c n;
                reachable = lib.filter (h: directNet c h != null) nn.acceptRelayed;
                missing = "F9b: collector '${c}' cannot reach '${n}': no shared network (collector: ${showList cn.networks}, node: ${showList (builtins.attrNames nn.addresses)})";
              in
              if net != null then
                {
                  relay = false;
                  hub = null;
                  address = nn.addresses.${net};
                  error = null;
                }
              else if nn.observeHub != null then
                via nn.observeHub
                // {
                  error =
                    if directNet c nn.observeHub == null then
                      "${missing} and its observeHub '${nn.observeHub}' is not directly reachable"
                    else
                      null;
                }
              else if reachable != [ ] then
                via (builtins.head reachable) // { error = null; }
              else
                {
                  relay = true;
                  hub = null;
                  address = null;
                  error = "${missing} and no reachable hub in relayedBy ${showList nn.acceptRelayed}";
                };
          legacy =
            if isLeaf then
              {
                relay = leafHub != null;
                hub = leafHub;
                address = addressFor cn leafHub nodes.${leafHub};
                error = null;
              }
            else
              {
                relay = false;
                hub = null;
                address = addressFor cn n nn;
                error = null;
              };
        in
        {
          collector = c;
          node = n;
          leaf = isLeaf;
        }
        // (if cn.networks == null then legacy else derived);
    in
    lib.concatMap (
      n:
      map (entry n) (
        lib.filter (
          c:
          let
            g = effectiveGrant f n c;
          in
          g != null && builtins.elem "observe" g.allow
        ) collectors
      )
    ) names;

  anyNetworks =
    f: lib.any (n: n.kind == "collector" && n.networks != null) (builtins.attrValues f.nodes);

  # F9f: a rendering never sets `leaf: true` on a peer that is not a fleet leaf.
  leafBitCensusOf =
    f: self: peers:
    lib.concatLists (
      lib.mapAttrsToList (
        name: e:
        lib.optional (
          (e.leaf or false) == true && (f.nodes.${name}.kind or null) != "leaf"
        ) "F9f: peers file for '${self}' sets leaf: true on non-leaf '${name}'"
      ) peers
    );

  check =
    raw:
    let
      fleet = evalFleet raw;
      nodes = fleet.nodes;
      nodeNames = builtins.attrNames nodes;
      isDeclared = n: builtins.hasAttr n nodes;

      # F1: every name in meshes, grants, relays, acceptRelayed is declared; no self-grant.
      f1Undeclared =
        lib.concatLists (
          lib.mapAttrsToList (
            g: gs:
            lib.optional (!isDeclared g) "F1: undeclared granter '${g}'"
            ++ lib.concatLists (
              lib.mapAttrsToList (
                e: _:
                lib.optional (!isDeclared e) "F1: undeclared grantee '${e}' under '${g}'"
                ++ lib.optional (g == e) "F1: self-grant on '${g}'"
              ) gs
            )
          ) fleet.grants
        )
        ++ lib.concatLists (
          lib.imap0 (
            i: m:
            lib.concatMap (
              mem: lib.optional (!isDeclared mem) "F1: undeclared mesh[${toString i}] member '${mem}'"
            ) m.members
          ) fleet.meshes
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            l: r:
            lib.optional (!isDeclared l) "F1: undeclared relay key '${l}'"
            ++ lib.optional (!isDeclared r.via) "F1: undeclared relay '${l}' via '${r.via}'"
            ++ lib.concatMap (t: lib.optional (!isDeclared t) "F1: undeclared relay '${l}' to '${t}'") r.to
          ) fleet.relays
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            name: n:
            lib.concatMap (
              h: lib.optional (!isDeclared h) "F1: undeclared acceptRelayed '${h}' on '${name}'"
            ) n.acceptRelayed
          ) nodes
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            h: r:
            lib.optional (!isDeclared h) "F1: undeclared route hub '${h}'"
            ++ lib.concatMap (
              m: lib.optional (!isDeclared m) "F1: undeclared route '${h}' member '${m}'"
            ) r.members
          ) fleet.routes
        );

      # F2: node name equals identity's derived name; no node named <u>.collector.
      f2Msgs = lib.concatLists (
        lib.mapAttrsToList (
          name: n:
          let
            id = identityOf fleet name;
            derived = deriveNameFromUri id;
          in
          lib.optional (derived != name) "F2: node '${name}' identity '${id}' derives '${toString derived}'"
          ++ lib.optional (
            n.kind == "node" && lib.hasSuffix ".collector" name
          ) "F2: node '${name}' must not be named '*.collector'"
        ) nodes
      );

      # F3: identities unique, none contains '*'.
      idsList = map (name: {
        inherit name;
        id = identityOf fleet name;
      }) nodeNames;
      f3Wildcard = lib.concatMap (
        x: lib.optional (lib.hasInfix "*" x.id) "F3: wildcard identity '${x.id}' on '${x.name}'"
      ) idsList;
      idGroups = builtins.groupBy (x: x.id) idsList;
      f3Dup = lib.concatLists (
        lib.mapAttrsToList (
          id: xs:
          lib.optional (builtins.length xs > 1)
            "F3: duplicate identity '${id}' on ${lib.concatMapStringsSep ", " (x: x.name) xs}"
        ) idGroups
      );

      # F4: leaf links & addresses; leaf->hub requires hub->leaf mailbox; mailbox iff target is leaf.
      f4Msgs =
        lib.concatLists (
          lib.mapAttrsToList (
            name: n:
            if n.kind == "node" then
              lib.optional (
                !validAddress n.address
              ) "F4a: node '${name}' has invalid address '${toString n.address}'"
            else if n.kind == "leaf" then
              let
                isLeafObserveCollector =
                  p:
                  isDeclared p
                  && nodes.${p}.kind == "collector"
                  && leafHubOf fleet name != null
                  && (fleet.grants.${name}.${p}.allow or [ ]) == [ "observe" ];
                partners = lib.unique (
                  (lib.filter (p: !(isLeafObserveCollector p)) (
                    if builtins.hasAttr name fleet.grants then builtins.attrNames fleet.grants.${name} else [ ]
                  ))
                  ++ lib.filter (g: builtins.hasAttr name (fleet.grants.${g} or { })) (
                    builtins.attrNames fleet.grants
                  )
                  ++ lib.optional (builtins.hasAttr name fleet.relays) fleet.relays.${name}.via
                );
              in
              lib.optional (partners == [ ]) "F4a: leaf '${name}' links no node"
              ++ lib.concatMap (
                p:
                lib.optional (
                  isDeclared p && nodes.${p}.kind != "node"
                ) "F4a: leaf '${name}' links non-node '${p}' (${nodes.${p}.kind})"
              ) partners
            else
              [ ]
          ) nodes
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            l: r:
            lib.optional (
              isDeclared l
              && isDeclared r.via
              && nodes.${l}.kind == "leaf"
              && !((fleet.grants.${r.via}.${l}.mailbox or false))
            ) "F4b: relay '${l}' via '${r.via}' requires '${r.via}' to grant '${l}' mailbox = true"
          ) fleet.relays
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            g: gs:
            lib.concatLists (
              lib.mapAttrsToList (
                e: gr:
                let
                  gIsLeaf = isDeclared g && nodes.${g}.kind == "leaf";
                  eIsLeaf = isDeclared e && nodes.${e}.kind == "leaf";
                in
                lib.optional (
                  gIsLeaf && isDeclared e && nodes.${e}.kind == "node" && !((fleet.grants.${e}.${g}.mailbox or false))
                ) "F4b: leaf '${g}' grant to '${e}' requires '${e}' to grant '${g}' mailbox = true"
                ++ lib.optional (eIsLeaf && !gr.mailbox) "F4c: grant '${g}' -> leaf '${e}' must set mailbox = true"
                ++ lib.optional (
                  !eIsLeaf && isDeclared e && gr.mailbox
                ) "F4c: grant '${g}' -> non-leaf '${e}' must not set mailbox = true"
              ) gs
            )
          ) fleet.grants
        );

      # F5: observe rules and collector restrictions (spec F5 erratum).
      f5Msgs =
        lib.concatLists (
          lib.mapAttrsToList (
            g: gs:
            lib.concatLists (
              lib.mapAttrsToList (
                e: gr:
                let
                  eIsCollector = isDeclared e && nodes.${e}.kind == "collector";
                  gIsNode = isDeclared g && nodes.${g}.kind == "node";
                  gIsLeaf = isDeclared g && nodes.${g}.kind == "leaf";
                  relayHub =
                    let
                      h = if gIsLeaf then leafHubOf fleet g else null;
                    in
                    if h != null && isDeclared h then h else null;
                  hubOwner = if relayHub != null then ownerOf fleet relayHub else null;
                  grantorOwner =
                    if !isDeclared g then
                      null
                    else if nodes.${g}.owner != null then
                      nodes.${g}.owner
                    else if gIsLeaf then
                      hubOwner
                    else
                      userOf g;
                  collectorOwner = if eIsCollector then ownerOf fleet e else userOf e;
                  extraOps = lib.filter (op: op != "observe" && !(builtins.elem op executorRights)) gr.allow;
                  badRights =
                    if gr.allow == [ ] then
                      "none"
                    else if extraOps != [ ] then
                      lib.concatStringsSep ", " extraOps
                    else
                      "";
                in
                if eIsCollector then
                  lib.optional (
                    (!gIsNode && !gIsLeaf) || grantorOwner != collectorOwner
                  ) "F5: grant '${g}' -> collector '${e}' must be from a node of '${collectorOwner}'"
                  ++
                    lib.optional (gIsLeaf && hubOwner != null && hubOwner != collectorOwner)
                      "F5: grant '${g}' -> collector '${e}' is relayed via '${relayHub}' which is not owned by '${collectorOwner}'"
                  ++
                    lib.optional (!(builtins.elem "observe" gr.allow) || extraOps != [ ])
                      "F5: grant '${g}' -> collector '${e}' must have allow = [ \"observe\" ] (offending rights: ${badRights})"
                  ++ lib.optional (
                    gr.targets != null || gr.principals != [ ]
                  ) "F5: grant '${g}' -> collector '${e}' must omit targets and principals"
                else
                  lib.optional (builtins.elem "observe" gr.allow) "F5: grant '${g}' -> '${e}' cannot grant observe to non-collector"
              ) gs
            )
          ) fleet.grants
        )
        ++ lib.concatLists (
          lib.imap0 (
            i: m:
            lib.optional (builtins.elem "observe" m.allow) "F5: mesh[${toString i}] must not grant observe"
          ) fleet.meshes
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            name: n:
            if n.kind == "collector" then
              lib.optional (
                (fleet.grants.${name} or { }) != { }
              ) "F5: collector '${name}' must not grant anything"
              ++ lib.optional (
                builtins.hasAttr name fleet.relays
                || lib.any (r: r.via == name || builtins.elem name r.to) (builtins.attrValues fleet.relays)
                || n.acceptRelayed != [ ]
              ) "F5: collector '${name}' must take no part in a relay"
            else
              [ ]
          ) nodes
        );

      # F6: mesh members are nodes, >= 2 per mesh.
      f6Msgs = lib.concatLists (
        lib.imap0 (
          i: m:
          lib.optional (builtins.length m.members < 2) "F6: mesh[${toString i}] must have at least 2 members"
          ++ lib.concatMap (
            mem:
            lib.optional (
              isDeclared mem && nodes.${mem}.kind != "node"
            ) "F6: mesh[${toString i}] member '${mem}' is not a node"
          ) m.members
        ) fleet.meshes
      );

      # F7: relays (i)-(v).
      f7Msgs =
        lib.concatLists (
          lib.mapAttrsToList (
            l: r:
            let
              h = r.via;
              gHL = if isDeclared h && isDeclared l then effectiveGrant fleet h l else null;
            in
            lib.optional (isDeclared l && nodes.${l}.kind != "leaf") "F7(v): relay key '${l}' must be a leaf"
            ++ lib.optional (
              isDeclared h && nodes.${h}.kind != "node"
            ) "F7(v): relay '${l}' via '${h}' must be a node"
            ++ lib.optional (
              isDeclared l
              && isDeclared h
              && nodes.${l}.kind == "leaf"
              && nodes.${h}.kind == "node"
              && (gHL == null || !(builtins.elem "send" gHL.allow))
            ) "F7(iii): relay '${l}' via '${h}' requires G(${h}, ${l}) to include send"
            ++ lib.concatMap (
              dest:
              let
                gRH = if isDeclared dest && isDeclared h then effectiveGrant fleet dest h else null;
                gHR = if isDeclared h && isDeclared dest then effectiveGrant fleet h dest else null;
              in
              lib.optional (
                isDeclared dest && nodes.${dest}.kind != "node"
              ) "F7(iii): relay '${l}' to '${dest}' must be a node"
              ++ lib.optional (
                isDeclared dest && isDeclared h && !(builtins.elem h nodes.${dest}.acceptRelayed)
              ) "F7(i): relay '${l}' to '${dest}' via '${h}' lacks acceptRelayed on '${dest}'"
              ++ lib.optional (
                isDeclared dest
                && isDeclared h
                && nodes.${dest}.kind == "node"
                && (gRH == null || !(builtins.elem "send" gRH.allow))
              ) "F7(iii): relay '${l}' to '${dest}' via '${h}' requires G(${dest}, ${h}) to include send"
              ++ lib.optional (
                isDeclared dest
                && isDeclared h
                && nodes.${dest}.kind == "node"
                && (gHR == null || gHR.targets == [ ])
              ) "F7(iii): relay '${l}' to '${dest}' via '${h}' requires non-empty G(${h}, ${dest})"
            ) r.to
          ) fleet.relays
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            dest: n:
            lib.concatMap (
              h:
              let
                relaysViaH = lib.filterAttrs (_: r: r.via == h) fleet.relays;
                anyHasDest = lib.any (r: builtins.elem dest r.to) (builtins.attrValues relaysViaH);
                allHaveDest = lib.all (r: builtins.elem dest r.to) (builtins.attrValues relaysViaH);
              in
              lib.optional (
                !anyHasDest
              ) "F7(iv): '${dest}' acceptRelayed '${h}' has no relay to '${dest}' via '${h}'"
              ++ lib.optional (
                anyHasDest && !allHaveDest
              ) "F7(ii): '${dest}' acceptRelayed '${h}' is missing from some relay via '${h}'"
            ) n.acceptRelayed
          ) nodes
        );

      # F8: no forward/relayed/relay in mesh/grant allow; observeLabels needs observe; non-empty & no retired prefixes.
      checkPolicyF8 =
        label: p:
        let
          forbiddenOps = lib.filter (
            op:
            builtins.elem op [
              "forward"
              "relayed"
              "relay"
            ]
          ) p.allow;
          badStrings = lib.filter (s: s == "" || lib.any (pre: lib.hasPrefix pre s) retiredPrefixes) (
            (if p.targets == null then [ ] else p.targets) ++ p.principals
          );
        in
        lib.optional (
          forbiddenOps != [ ]
        ) "F8: ${label} allow contains forbidden op(s): ${lib.concatStringsSep ", " forbiddenOps}"
        ++ lib.optional (
          p.observeLabels && !(builtins.elem "observe" p.allow)
        ) "F8: ${label} observeLabels requires observe in allow"
        ++ lib.optional (
          p.observeTranscript && !(builtins.elem "observe" p.allow)
        ) "F8: ${label} observeTranscript requires observe in allow"
        ++ lib.optional (
          p.observePublicOverrides && !(builtins.elem "observe" p.allow)
        ) "F8: ${label} observePublicOverrides requires observe in allow"
        ++ lib.optional (
          p.observePublic && !(builtins.elem "observe" p.allow)
        ) "F8: ${label} observePublic requires observe in allow"
        ++ lib.optional (
          lib.any (op: builtins.elem op executorRights) p.allow && !(builtins.elem "observe" p.allow)
        ) "F8: ${label} executor rights require observe in allow"
        ++ lib.optional (
          badStrings != [ ]
        ) "F8: ${label} targets/principals contains empty or retired string";

      f8Msgs =
        lib.concatLists (lib.imap0 (i: m: checkPolicyF8 "mesh[${toString i}]" m) fleet.meshes)
        ++ lib.concatLists (
          lib.mapAttrsToList (
            g: gs: lib.concatLists (lib.mapAttrsToList (e: gr: checkPolicyF8 "grant '${g}' -> '${e}'" gr) gs)
          ) fleet.grants
        );

      # F9: mesh conflict on a direction; explicit on mesh pair without replace; replace on uncovered pair.
      indexedMeshes = lib.imap0 (i: m: {
        inherit i m;
        norm = normPolicy m;
      }) fleet.meshes;
      f9MeshMsgs = lib.concatLists (
        builtins.map (
          a:
          lib.concatLists (
            builtins.map (
              b:
              if b.i <= a.i || a.norm == b.norm then
                [ ]
              else
                let
                  shared = lib.filter (x: builtins.elem x b.m.members) a.m.members;
                in
                lib.optional (
                  builtins.length shared >= 2
                ) "F9: mesh[${toString a.i}] and mesh[${toString b.i}] conflict on shared members"
            ) indexedMeshes
          )
        ) indexedMeshes
      );
      f9ExplicitMsgs = lib.concatLists (
        lib.mapAttrsToList (
          g: gs:
          lib.concatLists (
            lib.mapAttrsToList (
              e: gr:
              let
                covered = lib.any (m: builtins.elem g m.members && builtins.elem e m.members) fleet.meshes;
              in
              lib.optional (
                covered && !gr.replace
              ) "F9: explicit grant '${g}' -> '${e}' on mesh pair requires replace = true"
              ++ lib.optional (
                !covered && gr.replace
              ) "F9: explicit grant '${g}' -> '${e}' sets replace = true with no covering mesh"
            ) gs
          )
        ) fleet.grants
      );

      # F10: for two nodes of one user, G(a, b) is none iff G(b, a) is none.
      sameUserNodePairs = lib.concatLists (
        builtins.map (
          a:
          builtins.map
            (b: {
              inherit a b;
            })
            (
              lib.filter (
                b: a < b && nodes.${a}.kind == "node" && nodes.${b}.kind == "node" && userOf a == userOf b
              ) nodeNames
            )
        ) (lib.filter (a: nodes.${a}.kind == "node") nodeNames)
      );
      f10Msgs = lib.concatLists (
        builtins.map (
          pair:
          let
            ab = effectiveGrant fleet pair.a pair.b;
            ba = effectiveGrant fleet pair.b pair.a;
          in
          lib.optional (
            (ab == null) != (ba == null)
          ) "F10: one-sided grant between same-user nodes '${pair.a}' and '${pair.b}'"
        ) sameUserNodePairs
      );

      # F11: routes. The hub is a node; members are its owner's nodes or its leaves, linked
      # to it both ways, each in one route; the policy is well formed.
      routeMemberships = lib.concatLists (
        lib.mapAttrsToList (h: r: map (m: { inherit h m; }) r.members) fleet.routes
      );
      f11Msgs =
        lib.concatLists (
          lib.mapAttrsToList (
            h: r:
            lib.optional (isDeclared h && nodes.${h}.kind != "node") "F11: route hub '${h}' must be a node"
            ++ lib.optional (
              builtins.length (lib.unique r.members) < 2
            ) "F11: route '${h}' must have at least 2 members"
            ++ lib.optional (lib.unique r.members != r.members) "F11: route '${h}' lists a member twice"
            ++ lib.optional (builtins.any (
              m: builtins.hasAttr m fleet.routes
            ) r.members) "F11: route '${h}' member is itself a route hub"
            ++ lib.concatMap (
              m:
              let
                gHM = if isDeclared h && isDeclared m then effectiveGrant fleet h m else null;
                gMH = if isDeclared h && isDeclared m then effectiveGrant fleet m h else null;
              in
              lib.optional (m == h) "F11: route '${h}' lists its hub as a member"
              ++ lib.optional (
                isDeclared m && nodes.${m}.kind == "collector"
              ) "F11: route '${h}' member '${m}' is a collector"
              ++ lib.optional (
                isDeclared m && isDeclared h && nodes.${m}.kind == "node" && userOf m != userOf h
              ) "F11: route '${h}' member '${m}' belongs to another owner"
              ++ lib.optional (
                isDeclared m
                && isDeclared h
                && m != h
                && (
                  gHM == null || gMH == null || !(builtins.elem "send" gHM.allow) || !(builtins.elem "send" gMH.allow)
                )
              ) "F11: route '${h}' member '${m}' needs G(${h}, ${m}) and G(${m}, ${h}) to include send"
            ) r.members
            ++ checkPolicyF8 "route '${h}'" (
              r
              // {
                allow = [ ];
                observeLabels = false;
                observeTranscript = false;
                observePublicOverrides = false;
                observePublic = false;
              }
            )
          ) fleet.routes
        )
        ++ lib.concatLists (
          lib.mapAttrsToList (
            m: xs: lib.optional (builtins.length xs > 1) "F11: '${m}' is a member of more than one route"
          ) (builtins.groupBy (x: x.m) routeMemberships)
        );

      # F9a-F9e: derived observation routing (F9b-F9d only for a collector with `networks`).
      f9aMsgs = lib.concatLists (
        lib.mapAttrsToList (
          name: n:
          if n.networks == null then
            [ ]
          else if n.kind != "collector" then
            [ "F9a: networks is set on '${name}', which is not a collector" ]
          else
            lib.optional (builtins.elem "" n.networks) "F9a: collector '${name}' lists an empty network name"
            ++ lib.optional (
              lib.unique n.networks != n.networks
            ) "F9a: collector '${name}' lists a duplicate network name: ${showList n.networks}"
        ) nodes
      );
      f9eMsgs = lib.concatLists (
        lib.mapAttrsToList (
          name: n:
          let
            h = n.observeHub;
            hubMsgs =
              if !isDeclared h then
                [ "F9e: observeHub of '${name}' names undeclared '${h}'" ]
              else if nodes.${h}.kind != "node" then
                [ "F9e: observeHub of '${name}' names non-node '${h}' (${nodes.${h}.kind})" ]
              else
                lib.optional (h == name) "F9e: observeHub of '${name}' names the node itself";
          in
          if h == null then
            [ ]
          else if n.kind == "leaf" then
            if builtins.hasAttr name fleet.relays then
              [ "F9e: leaf '${name}' sets observeHub and has a relay; the relay's hub is its observation hub" ]
            else if hubMsgs != [ ] then
              hubMsgs
            else
              lib.optional (
                effectiveGrant fleet h name == null || effectiveGrant fleet name h == null
              ) "F9e: observeHub of leaf '${name}' names '${h}', which is not peered with it both ways"
          else if n.kind != "node" then
            [ "F9e: observeHub is set on '${name}', which is not a node" ]
          else
            hubMsgs
        ) nodes
      );
      derivedPlan = lib.filter (e: nodes.${e.collector}.networks != null) (planOf fleet);
      f9bMsgs = lib.concatMap (e: lib.optional (e.error != null) e.error) derivedPlan;
      f9cMsgs = lib.concatMap (
        e:
        let
          inherit (e) hub node collector;
          pre = "F9c: collector '${collector}' relays '${node}' via '${hub}'";
          gHC = effectiveGrant fleet hub collector;
          gNC = effectiveGrant fleet node collector;
          has = g: op: g != null && builtins.elem op g.allow;
          flag =
            name:
            lib.optional (
              gNC.${name} && !(gHC != null && gHC.${name})
            ) "${pre}: G(${hub}, ${collector}) lacks ${name}, which G(${node}, ${collector}) carries";
        in
        if e.leaf || !e.relay || e.error != null || !isDeclared hub then
          [ ]
        else
          lib.optional (nodes.${hub}.kind != "node") "${pre}: the hub is not a node"
          ++ lib.optional (hub == node) "${pre}: the hub is the node itself"
          ++ lib.optional (
            effectiveGrant fleet hub node == null || effectiveGrant fleet node hub == null
          ) "${pre}: no peering both ways between '${hub}' and '${node}'"
          ++ lib.optional (!has gHC "observe") "${pre}: G(${hub}, ${collector}) lacks observe"
          ++ flag "observeLabels"
          ++ flag "observeTranscript"
          ++ flag "observePublic"
          ++ lib.optional (
            has gNC "executor_observe" && !has gHC "executor_observe"
          ) "${pre}: G(${hub}, ${collector}) lacks executor_observe, which G(${node}, ${collector}) carries"
          ++
            lib.optional (ownerOf fleet hub != ownerOf fleet collector)
              "${pre}: the hub's owner '${ownerOf fleet hub}' is not the collector's owner '${ownerOf fleet collector}'"
      ) derivedPlan;
      f9dMsgs = lib.concatMap (
        e:
        lib.optional (e.relay && nodes.${e.collector}.from != null)
          "F9d: collector '${e.collector}' sets from ${
            showList nodes.${e.collector}.from
          }, which relayed '${e.node}' would carry on its collector entry (a relayed read refuses it)"
      ) derivedPlan;

      allFailures =
        f1Undeclared
        ++ f2Msgs
        ++ f3Wildcard
        ++ f3Dup
        ++ f4Msgs
        ++ f5Msgs
        ++ f6Msgs
        ++ f7Msgs
        ++ f8Msgs
        ++ f9MeshMsgs
        ++ f9ExplicitMsgs
        ++ f10Msgs
        ++ f11Msgs
        ++ f9aMsgs
        ++ f9bMsgs
        ++ f9cMsgs
        ++ f9dMsgs
        ++ f9eMsgs;
    in
    if allFailures == [ ] then
      [ ]
    else
      map (message: {
        assertion = false;
        inherit message;
      }) allFailures;

  assertFleet =
    raw:
    let
      res = check raw;
    in
    if res == [ ] then
      evalFleet raw
    else
      builtins.throw (lib.concatMapStringsSep "\n" (c: c.message) res);

  portOf =
    viewer:
    if viewer.listenPort != null then
      toString viewer.listenPort
    else
      let
        m = builtins.match "^.*:([0-9]{1,5})$" (if viewer.address == null then "" else viewer.address);
      in
      if m != null then builtins.elemAt m 0 else "7788";

  addressFor =
    viewer: nName: n:
    if n.kind != "node" then
      "${nName}.invalid:${portOf viewer}"
    else if viewer.network != null && builtins.hasAttr viewer.network n.addresses then
      n.addresses.${viewer.network}
    else
      n.address;

  caFor =
    fleet: viewer:
    let
      raw = if viewer.ca != null then viewer.ca else fleet.ca;
    in
    if raw == null then null else "${raw}";

  peersFor =
    {
      fleet,
      self,
    }:
    let
      f = assertFleet fleet;
      viewer = f.nodes.${self};
      viewerCa = caFor f viewer;
      others = lib.filter (n: n != self) (builtins.attrNames f.nodes);
      mkEntry =
        nName:
        let
          n = f.nodes.${nName};
          # G(self, nName) is what nName may do at self; G(nName, self) is what self may do at nName.
          gIn = effectiveGrant f self nName;
          gOut = effectiveGrant f nName self;
          relayedLeafGrants =
            if viewer.kind == "node" && n.kind == "collector" then
              lib.filter (g: g != null) (
                map (l: if leafHubOf f l == self then effectiveGrant f l nName else null) (
                  lib.filter (l: f.nodes.${l}.kind == "leaf") (builtins.attrNames f.nodes)
                )
              )
            else
              [ ];
          hasRelayedObserve = relayedLeafGrants != [ ];
          isDefaultRoute = viewer.kind == "leaf" && (f.relays.${self}.via or null) == nName;
          ownRoute = f.routes.${nName} or { members = [ ]; };
        in
        if gIn == null && gOut == null && !hasRelayedObserve then
          null
        else
          let
            allow =
              if gIn != null then
                gIn.allow
              else if hasRelayedObserve then
                [ "observe" ]
              else
                [ ];
            targets =
              if gIn != null then
                gIn.targets
              else if hasRelayedObserve then
                null
              else
                [ ];
            principals = if gIn != null then gIn.principals else [ ];
            observeLabels =
              (if gIn != null then gIn.observeLabels else false)
              || lib.any (g: g.observeLabels) relayedLeafGrants;
            observeTranscript =
              (if gIn != null then gIn.observeTranscript else false)
              || lib.any (g: g.observeTranscript) relayedLeafGrants;
            observePublicOverrides = gIn != null && gIn.observePublicOverrides;
            observePublic =
              (if gIn != null then gIn.observePublic else false)
              || lib.any (g: g.observePublic) relayedLeafGrants;
          in
          {
            address = addressFor viewer nName n;
            ca = viewerCa;
            identities = [ (identityOf f nName) ];
            inherit
              allow
              targets
              principals
              observeLabels
              observeTranscript
              observePublicOverrides
              observePublic
              ;
            from = n.from;
            leaf = n.kind == "leaf";
            defaultRoute = isDefaultRoute;
            # This node's designated hub carries the route; a hub marks the entries it relays.
            route =
              if builtins.elem self ownRoute.members then
                {
                  members = lib.sort builtins.lessThan (lib.filter (m: m != self) ownRoute.members);
                  inherit (ownRoute) allow principals targets;
                }
              else
                null;
            routed = builtins.elem nName (f.routes.${self}.members or [ ]);
            pin = null;
            pinFromCert = null;
            dial = null;
          };
      peers = lib.filterAttrs (_: v: v != null) (lib.genAttrs others mkEntry);
      census = if anyNetworks f then leafBitCensusOf f self peers else [ ];
    in
    if census == [ ] then peers else builtins.throw (lib.concatStringsSep "\n" census);

  peersRenderedFor = args: lib.mapAttrs xmsgLib.renderPeer (peersFor args);

  # The hub's routes, the relayed node's routes and the collector's relay source all come from
  # `planOf`: one function, one triple per relayed (node, collector).
  reverseObserveFor =
    {
      fleet,
      self,
    }:
    let
      f = assertFleet fleet;
      viewer = f.nodes.${self};
      relayed = lib.filter (e: e.relay) (planOf f);
      asHub = lib.filter (e: e.hub == self) relayed;
      asNode = lib.filter (e: e.node == self) relayed;
      routes = map (e: {
        hub = identityOf f e.hub;
        leaf = identityOf f e.node;
        collector = identityOf f e.collector;
      }) (lib.filter (e: e.hub == self || e.node == self) relayed);
    in
    if viewer.kind == "collector" || routes == [ ] then
      null
    else
      lib.optionalAttrs (asHub != [ ]) { hub_enabled = true; }
      // lib.optionalAttrs (asNode != [ ]) { leaf_enabled = true; }
      // {
        inherit routes;
      };

  peersJsonFor =
    args:
    let
      rendered = peersRenderedFor args;
      rev = reverseObserveFor args;
    in
    if rev == null then
      builtins.toJSON rendered
    else
      builtins.toJSON {
        peers = rendered;
        reverse_observe = rev;
      };

  collectorSourcesFor =
    {
      fleet,
      self,
    }:
    let
      # N8 equivalence (counting any grant to self) holds unconditionally because assertFleet throws on F5 first and self is a collector.
      f = assertFleet fleet;
      viewer = f.nodes.${self};
      viewerCa = caFor f viewer;
    in
    if viewer.kind != "collector" then
      builtins.throw "collectorSourcesFor: '${self}' is not a collector"
    else
      map (
        e:
        # A leaf is always a relay source; one with no relay fails on its missing hub, as before.
        if e.relay || e.leaf then
          {
            node = e.node;
            relay = {
              hub = identityOf f e.hub;
              leaf = identityOf f e.node;
              inherit (e) address;
              ca = viewerCa;
            };
          }
          // lib.optionalAttrs e.leaf { outbound_only = true; }
        else
          {
            node = e.node;
            inherit (e) address;
            identity = identityOf f e.node;
            ca = viewerCa;
          }
      ) (lib.filter (e: e.collector == self) (planOf f));

  reachableFor =
    {
      fleet,
      self,
    }:
    let
      f = assertFleet fleet;
      direct = lib.filter (
        nName:
        let
          g = effectiveGrant f nName self;
        in
        nName != self && g != null && builtins.elem "send" g.allow
      ) (lib.sort builtins.lessThan (builtins.attrNames f.nodes));
      relayed =
        if builtins.hasAttr self f.relays then
          [
            {
              inherit (f.relays.${self}) via;
              to = lib.sort builtins.lessThan f.relays.${self}.to;
            }
          ]
        else
          [ ];
    in
    {
      inherit direct relayed;
    };
  observePlanFor = { fleet }: map (e: removeAttrs e [ "error" ]) (planOf (assertFleet fleet));

  leafBitCensus =
    {
      fleet,
      self,
      peers,
    }:
    leafBitCensusOf (assertFleet fleet) self peers;

  checkFinal =
    {
      value,
      self,
      file,
      hostOwned ? [ ],
    }:
    let
      f = assertFleet value;
      derived = peersRenderedFor {
        fleet = value;
        inherit self;
      };
      derivedNames = builtins.attrNames derived;
      fleetIdentities = map (n: identityOf f n) (builtins.attrNames f.nodes);

      # S: file structure classification by `peers` key alone.
      isFileAttrs = builtins.isAttrs file;
      isWrapped = isFileAttrs && builtins.hasAttr "peers" file;
      knownTopKeys = [
        "peers"
        "hub"
        "deny"
        "reverse_observe"
        "discovery"
        "owner_attested_send"
      ];
      sTopFailures =
        if !isFileAttrs then
          [ "checkFinal S: peers file must be an attrset." ]
        else if isWrapped then
          (lib.optional (builtins.hasAttr "hub" file) "checkFinal hub refusal: 'hub' section is not allowed in fleet peers files.")
          ++ (map (k: "checkFinal S: unknown top-level key '${k}' in wrapped peers file.") (
            lib.filter (k: !(builtins.elem k knownTopKeys)) (builtins.attrNames file)
          ))
          ++ (lib.optional (
            !builtins.isAttrs file.peers
          ) "checkFinal S: 'peers' in wrapped peers file must be an attrset.")
        else
          [ ];

      rawEntries =
        if !isFileAttrs then
          { }
        else if isWrapped then
          (if builtins.isAttrs file.peers then file.peers else { })
        else
          file;

      sMemberFailures = lib.concatLists (
        lib.mapAttrsToList (
          name: val:
          lib.optional (!builtins.isAttrs val) "checkFinal S[${name}]: peer entry must be an attrset."
        ) rawEntries
      );

      validMembers = lib.filterAttrs (_: builtins.isAttrs) rawEntries;

      # K: canonical spelling of raw entries (CS3 only).
      allowedEntryKeys = [
        "name"
        "address"
        "pin"
        "ca"
        "identities"
        "allow"
        "from"
        "leaf"
        "principals"
        "targets"
        "dial"
        "default_route"
        "observe_labels"
        "observe_transcript"
        "observe_public_overrides"
        "observe_public"
        "route"
        "routed"
      ];
      boolKeys = [
        "leaf"
        "observe_labels"
        "observe_transcript"
        "observe_public_overrides"
        "observe_public"
        "default_route"
        "routed"
      ];
      strKeys = [
        "name"
        "address"
        "pin"
        "ca"
      ];
      listStrKeys = [
        "identities"
        "allow"
        "from"
        "principals"
        "targets"
      ];
      isValidKeyType =
        k: v:
        if builtins.elem k boolKeys then
          builtins.isBool v
        else if builtins.elem k strKeys then
          builtins.isString v
        else if k == "dial" then
          builtins.isString v && v == "outbound"
        else if k == "route" then
          builtins.isAttrs v
        else if builtins.elem k listStrKeys then
          builtins.isList v && lib.all builtins.isString v
        else
          true;

      kFailures = lib.concatLists (
        lib.mapAttrsToList (
          name: raw:
          let
            keys = builtins.attrNames raw;
            ka = map (k: "checkFinal K(a)[${name}]: unknown key '${k}'.") (
              lib.filter (k: !(builtins.elem k allowedEntryKeys)) keys
            );
            kb = map (k: "checkFinal K(b)[${name}]: key '${k}' must not be null.") (
              lib.filter (k: raw.${k} == null) keys
            );
            kc = map (k: "checkFinal K(c)[${name}]: key '${k}' has invalid type or value.") (
              lib.filter (
                k: builtins.elem k allowedEntryKeys && raw.${k} != null && !(isValidKeyType k raw.${k})
              ) keys
            );
          in
          ka ++ kb ++ kc
        ) validMembers
      );

      strippedMembers = lib.mapAttrs (
        _: raw: lib.filterAttrs (k: v: v != null && isValidKeyType k v) raw
      ) validMembers;

      viewFor = stripped: {
        pin = stripped.pin or null;
        pinFromCert = null;
        ca = stripped.ca or null;
        identities = stripped.identities or null;
        from = stripped.from or null;
        observeLabels = builtins.hasAttr "observe_labels" stripped;
        observeTranscript = builtins.hasAttr "observe_transcript" stripped;
        observePublicOverrides = builtins.hasAttr "observe_public_overrides" stripped;
        observePublic = builtins.hasAttr "observe_public" stripped;
        allow = stripped.allow or [ ];
        leaf = stripped.leaf or false;
        dial = stripped.dial or null;
      };

      cs3Failures = lib.concatLists (
        lib.mapAttrsToList (
          name: stripped: xmsgLib.peerAssertions "checkFinal CS3[${name}]" (viewFor stripped)
        ) strippedMembers
      );

      # V1: each derived entry equals its derived rendering (total, never unguarded lookup).
      v1Failures = lib.concatLists (
        map (
          n:
          if !(builtins.hasAttr n strippedMembers) then
            [ "checkFinal V1: derived entry '${n}' is missing from peers file." ]
          else if strippedMembers.${n} != derived.${n} then
            [ "checkFinal V1: derived entry '${n}' differs from fleet-derived rendering." ]
          else
            [ ]
        ) derivedNames
      );

      # V2: names lie in derived U hostOwned; every hostOwned present; no fleet name/identity collision; no pin.
      v2ExtraFailures = lib.concatLists (
        lib.mapAttrsToList (
          n: _:
          lib.optional (
            !(builtins.hasAttr n derived) && !(builtins.elem n hostOwned)
          ) "checkFinal V2: entry '${n}' is neither derived from fleet nor listed in hostOwned."
        ) strippedMembers
      );
      v2HostOwnedFailures = lib.concatLists (
        map (
          h:
          (lib.optional (
            !(builtins.hasAttr h strippedMembers)
          ) "checkFinal V2: hostOwned entry '${h}' is missing from peers file.")
          ++ (lib.optional (builtins.hasAttr h f.nodes) "checkFinal V2: hostOwned name '${h}' collides with a fleet node.")
          ++ lib.optionals (builtins.hasAttr h strippedMembers) (
            let
              e = strippedMembers.${h};
            in
            (lib.optional (builtins.any (id: builtins.elem id fleetIdentities) (
              e.identities or [ ]
            )) "checkFinal V2: hostOwned entry '${h}' carries a fleet node's identity.")
            ++ (lib.optional (builtins.hasAttr "pin" e) "checkFinal V2: hostOwned entry '${h}' must not use pin in fleet mode.")
          )
        ) hostOwned
      );

      # V3: at most one default_route.
      defaultRouteNames = lib.filter (n: (strippedMembers.${n}.default_route or false) == true) (
        builtins.attrNames strippedMembers
      );
      v3Failures =
        lib.optional (builtins.length defaultRouteNames > 1)
          "checkFinal V3: at most one entry may set default_route (found: ${lib.concatStringsSep ", " defaultRouteNames}).";

      # V4: CA-only clause (reads CS3 view).
      v4Failures = lib.concatLists (
        lib.mapAttrsToList (
          n: stripped:
          lib.optional (
            (viewFor stripped).ca == null
          ) "checkFinal V4: entry '${n}' must use ca (CA-only in fleet mode)."
        ) strippedMembers
      );

      # V6: every leaf = true entry is derived from a mailbox grant or is hostOwned.
      v6Failures = lib.concatLists (
        lib.mapAttrsToList (
          n: e:
          let
            isDerivedLeaf = builtins.hasAttr n derived && (derived.${n}.leaf or false) == true;
          in
          lib.optional ((e.leaf or false) == true && !isDerivedLeaf && !(builtins.elem n hostOwned))
            "checkFinal V6: leaf = true on '${n}' is only valid for a fleet mailbox leaf or a hostOwned entry."
        ) strippedMembers
      );

      # V7: forward/relayed/relay only on derived entries matching §6; no hostOwned carries them or default_route.
      relayRights = [
        "forward"
        "relayed"
        "relay"
      ];
      hasRelayRight = e: builtins.any (r: builtins.elem r (e.allow or [ ])) relayRights;
      v7Failures = lib.concatLists (
        lib.mapAttrsToList (
          n: e:
          if builtins.elem n hostOwned then
            (lib.optional (hasRelayRight e) "checkFinal V7: hostOwned entry '${n}' must not grant forward, relayed, or relay.")
            ++ (lib.optional (
              (e.default_route or false) == true
            ) "checkFinal V7: hostOwned entry '${n}' must not set default_route.")
          else if builtins.hasAttr n derived then
            let
              dRelay = lib.filter (r: builtins.elem r (derived.${n}.allow or [ ])) relayRights;
              eRelay = lib.filter (r: builtins.elem r (e.allow or [ ])) relayRights;
            in
            lib.optional (
              dRelay != eRelay
            ) "checkFinal V7: relay rights on '${n}' must match fleet-derived §6 rights."
          else
            lib.optional (hasRelayRight e) "checkFinal V7: non-derived entry '${n}' must not grant forward, relayed, or relay."
        ) strippedMembers
      );

      # V8: route and routed only as the fleet derives them.
      v8Failures = lib.concatLists (
        lib.mapAttrsToList (
          n: e:
          lib.optional (
            (builtins.hasAttr "route" e || builtins.hasAttr "routed" e) && !(builtins.hasAttr n derived)
          ) "checkFinal V8: entry '${n}' must not carry route or routed unless the fleet derives them."
        ) strippedMembers
      );

      # R1: reverse_observe matches fleet-derived reverse_observe when derivedRev != null.
      derivedRev = reverseObserveFor {
        fleet = value;
        inherit self;
      };
      revFailures =
        if derivedRev == null then
          [ ]
        else if !isWrapped || !(builtins.hasAttr "reverse_observe" file) then
          [
            "checkFinal R1: fleet derives reverse_observe for '${self}', so peers file must be wrapped with 'reverse_observe'."
          ]
        else if file.reverse_observe != derivedRev then
          [ "checkFinal R1: 'reverse_observe' differs from fleet-derived reverse_observe." ]
        else
          [ ];

      # OA: owner_attested_send mirrors the server's Policy/Acceptance (deny_unknown_fields) and
      # its validate(); send_to further names fleet nodes, once each.
      oaFailures =
        let
          oa = file.owner_attested_send;
          msg = m: "checkFinal OA: owner_attested_send${m}";
          # A server field: a non-blank string of at most 512 bytes with no control characters.
          isField =
            v:
            builtins.isString v
            && builtins.match "[[:space:]]*" v == null
            && builtins.stringLength v <= 512
            && builtins.match "[^[:cntrl:]]*" v != null;
          # spiffe://<domain>/host/<host>/user/<user> or .../ns/<ns>/sa/<sa>; parts non-empty, no '.', no '*'.
          isNodeUri = v: builtins.match "spiffe://[^/*]*/(host/[^/.*]+/user|ns/[^/.*]+/sa)/[^/.*]+" v != null;
          isPin = v: builtins.match "[[:space:]]*(sha256:|SHA256:)?[0-9a-fA-F]{64}[[:space:]]*" v != null;
          sendTo = oa.send_to or [ ];
          sendToFailures =
            if !builtins.isList sendTo then
              [ (msg ".send_to must be a list of node names.") ]
            else
              (lib.optional (builtins.length sendTo > 64) (msg ".send_to names more than 64 nodes."))
              ++ lib.concatMap (
                n:
                if !builtins.isString n then
                  [ (msg ".send_to entries must be strings.") ]
                else
                  lib.optional (!builtins.hasAttr n f.nodes) (msg ".send_to: '${n}' is not a fleet node.")
              ) sendTo
              ++ map (n: msg ".send_to: '${n}' is listed more than once.") (
                lib.unique (lib.filter (n: lib.count (m: m == n) sendTo > 1) sendTo)
              );
          # accept = { leaf; owners = [ { issuer; subject; } ... ]; }: exact (issuer, subject)
          # pairs, at least one, unique, at most 64. The legacy single form
          # { leaf; issuer; subject; } (all older daemons parse) is read only without `owners`.
          # The legacy single form may still carry display_name (string or null); the server
          # accepts and ignores it there. The owners form refuses it.
          isLegacy = !(builtins.hasAttr "owners" accept);
          acceptKeys = [
            "leaf"
            "owners"
            "issuer"
            "subject"
          ]
          ++ lib.optional isLegacy "display_name";
          ownerKeys = [
            "issuer"
            "subject"
          ];
          accept = oa.accept or null;
          owners = accept.owners;
          fieldFailures =
            path: o:
            lib.concatMap (
              k: lib.optional (!isField (o.${k} or null)) (msg "${path}.${k} must be a non-empty string.")
            ) ownerKeys;
          ownersFailures =
            if builtins.hasAttr "issuer" accept || builtins.hasAttr "subject" accept then
              [ (msg ".accept: owners cannot be combined with the legacy issuer and subject.") ]
            else if !builtins.isList owners || owners == [ ] then
              [ (msg ".accept.owners must be a non-empty list of { issuer, subject }.") ]
            else
              (lib.optional (builtins.length owners > 64) (msg ".accept.owners lists more than 64 owners."))
              ++ lib.concatLists (
                lib.imap0 (
                  i: o:
                  let
                    path = ".accept.owners.${toString i}";
                  in
                  if !builtins.isAttrs o then
                    [ (msg "${path} must be an attrset { issuer, subject }.") ]
                  else
                    map (k: msg "${path}: unknown key '${k}'.") (
                      lib.filter (k: !(builtins.elem k ownerKeys)) (builtins.attrNames o)
                    )
                    ++ fieldFailures path o
                ) owners
              )
              ++ lib.optional (builtins.length (lib.unique owners) != builtins.length owners) (
                msg ".accept.owners lists an (issuer, subject) pair more than once."
              );
          acceptFailures =
            if accept == null then
              [ ]
            else if !builtins.isAttrs accept then
              [ (msg ".accept must be an attrset.") ]
            else
              map (k: msg ".accept: unknown key '${k}'.") (
                lib.filter (k: !(builtins.elem k acceptKeys)) (builtins.attrNames accept)
              )
              ++ (if isLegacy then fieldFailures ".accept" accept else ownersFailures)
              ++ lib.optional (
                isLegacy
                && !(builtins.isString (accept.display_name or null) || (accept.display_name or null) == null)
              ) (msg ".accept.display_name must be a string or null.")
              ++ lib.optional (
                !(builtins.isString (accept.leaf or null) && (isNodeUri accept.leaf || isPin accept.leaf))
              ) (msg ".accept.leaf must be an exact spiffe:// node URI or an SPKI SHA-256 pin.");
        in
        if !isWrapped || !(builtins.hasAttr "owner_attested_send" file) then
          [ ]
        else if !builtins.isAttrs oa then
          [ (msg " must be an attrset.") ]
        else
          map (k: msg ": unknown key '${k}'.") (
            lib.filter (
              k:
              !(builtins.elem k [
                "send_to"
                "accept"
              ])
            ) (builtins.attrNames oa)
          )
          ++ sendToFailures
          ++ acceptFailures;

      allMessages =
        sTopFailures
        ++ sMemberFailures
        ++ kFailures
        ++ v1Failures
        ++ v2ExtraFailures
        ++ v2HostOwnedFailures
        ++ v3Failures
        ++ v4Failures
        ++ v6Failures
        ++ v7Failures
        ++ v8Failures
        ++ revFailures
        ++ oaFailures;
    in
    (map (message: {
      assertion = false;
      inherit message;
    }) allMessages)
    ++ cs3Failures;
in
{
  type = fleetType;
  inherit
    check
    checkFinal
    peersFor
    peersRenderedFor
    peersJsonFor
    reverseObserveFor
    collectorSourcesFor
    reachableFor
    observePlanFor
    leafBitCensus
    ;
}
