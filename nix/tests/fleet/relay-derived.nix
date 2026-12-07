# RS-9: derived observation routing (`networks`, `acceptRelayed`, `observeHub`, F9a-F9f).
{ lib, fleet }:
let
  fx = import ./relay-fixture.nix { inherit lib; };
  c = "sini.collector";
  ca = "/etc/xmsg/ca/root.crt";
  id = {
    cortex = "spiffe://example.org/host/cortex/user/sini";
    blade = "spiffe://example.org/host/blade/user/sini";
    patch = "spiffe://example.org/host/patch/user/sini";
    zhub = "spiffe://example.org/host/zhub/user/sini";
    ahub = "spiffe://example.org/host/ahub/user/sini";
    gateway = "spiffe://example.org/ns/leaves/sa/xmsg-gateway";
    collector = "spiffe://example.org/host/collector/user/sini";
    vic = "spiffe://example.org/host/collector/user/vic";
    axon = "spiffe://example.org/host/axon/user/sini";
  };

  with' = value: patch: lib.recursiveUpdate value patch;
  withNetworks = value: networks: with' value { nodes.${c}.networks = networks; };
  lan = withNetworks fx.base [ "lan" ];
  # multiHub with blade's acceptRelayed in a given declared order (F7 needs all four hubs).
  hubOrder =
    order: with' (withNetworks fx.multiHub [ "lan" ]) { nodes."sini.blade".acceptRelayed = order; };

  sources =
    value:
    fleet.collectorSourcesFor {
      fleet = value;
      self = c;
    };
  sourceOf = value: node: lib.findFirst (s: s.node == node) null (sources value);
  reverse =
    value: self:
    fleet.reverseObserveFor {
      fleet = value;
      inherit self;
    };
  routesOf =
    value: self:
    let
      r = reverse value self;
    in
    if r == null then [ ] else r.routes;
  messages = value: map (x: x.message) (lib.filter (x: !x.assertion) (fleet.check value));
  # The fault cell: one message starting with `prefix` and containing every `parts` string.
  expectF9 = name: prefix: parts: value: {
    inherit name;
    ok = lib.any (m: lib.hasPrefix prefix m && lib.all (p: lib.hasInfix p m) parts) (messages value);
  };
  triple = hub: node: {
    inherit hub;
    leaf = node;
    collector = id.collector;
  };
  relaySource = node: leaf: address: {
    inherit node;
    relay = {
      hub = id.cortex;
      inherit leaf address ca;
    };
  };

  nullFleet = withNetworks fx.nullThrowing null;
  vector = name: builtins.readFile (../../../tests/vectors/fleet/relay-null + "/${name}.json");
in
# D3: `networks = null` with a node whose `addresses` throws renders the base bytes.
map (self: {
  name = "RS-9 null networks: ${self} peers file is byte-identical to the base";
  ok =
    fleet.peersJsonFor {
      fleet = nullFleet;
      inherit self;
    } == vector self;
}) fx.viewers
++ [
  {
    name = "RS-9 null networks: collector sources are byte-identical to the base";
    ok = builtins.toJSON (sources nullFleet) == vector c;
  }
  {
    name = "RS-9 lan: fleet.check passes";
    ok = messages lan == [ ];
  }
  {
    name = "RS-9 lan: exactly one source per node; addressed node direct, others relayed via cortex's lan";
    ok =
      sources lan == [
        {
          node = "sini.axon";
          address = "10.0.0.3:7788";
          identity = "spiffe://example.org/host/axon/user/sini";
          inherit ca;
        }
        (relaySource "sini.blade" id.blade "10.0.0.1:7788")
        {
          node = "sini.cortex";
          address = "10.0.0.1:7788";
          identity = id.cortex;
          inherit ca;
        }
        (relaySource "sini.patch" id.patch "10.0.0.1:7788")
        (relaySource "xmsg-gateway.leaves" id.gateway "10.0.0.1:7788" // { outbound_only = true; })
      ];
  }
  {
    name = "RS-9 lan: the hub renders the relayed nodes' triples beside its leaf's";
    ok =
      reverse lan "sini.cortex" == {
        hub_enabled = true;
        routes = [
          (triple id.cortex id.blade)
          (triple id.cortex id.patch)
          (triple id.cortex id.gateway)
        ];
      };
  }
  {
    name = "RS-9 lan: the relayed node renders its own triple";
    ok =
      reverse lan "sini.blade" == {
        leaf_enabled = true;
        routes = [ (triple id.cortex id.blade) ];
      };
  }
  {
    name = "RS-9 lan: a direct node renders no reverse_observe";
    ok = reverse lan "sini.axon" == null;
  }
  {
    name = "RS-9 lan: the hub's peer entry for a relayed node stays leaf = false (F9f clean)";
    ok =
      let
        peers = fleet.peersRenderedFor {
          fleet = lan;
          self = "sini.cortex";
        };
      in
      (peers."sini.blade".leaf or false) == false
      &&
        fleet.leafBitCensus {
          fleet = lan;
          self = "sini.cortex";
          inherit peers;
        } == [ ];
  }
  {
    name = "RS-9 lan: checkFinal accepts the rendered hub peers file";
    ok =
      fleet.checkFinal {
        value = lan;
        self = "sini.cortex";
        file = builtins.fromJSON (
          fleet.peersJsonFor {
            fleet = lan;
            self = "sini.cortex";
          }
        );
      } == [ ];
  }
  {
    name = "RS-9 networks only: adding tailnet makes blade direct and drops its triples, no node edit";
    ok =
      let
        moved = withNetworks fx.base [
          "lan"
          "tailnet"
        ];
      in
      moved.nodes == fx.base.nodes // { ${c} = moved.nodes.${c}; }
      &&
        sourceOf moved "sini.blade" == {
          node = "sini.blade";
          address = "blade.ts.example:7788";
          identity = id.blade;
          inherit ca;
        }
      && reverse moved "sini.blade" == null
      &&
        (reverse moved "sini.cortex").routes == [
          (triple id.cortex id.patch)
          (triple id.cortex id.gateway)
        ];
  }
  {
    name = "RS-9 hubs: the first declared hub unreachable, the second is chosen";
    ok =
      (sourceOf (hubOrder [
        "sini.far"
        "sini.zhub"
        "sini.ahub"
        "sini.cortex"
      ]) "sini.blade").relay.hub == id.zhub;
  }
  {
    # D1: sorted order would pick sini.ahub.
    name = "RS-9 hubs: two reachable hubs in non-alphabetical declared order, the first declared wins";
    ok =
      let
        value = hubOrder [
          "sini.zhub"
          "sini.ahub"
          "sini.far"
          "sini.cortex"
        ];
      in
      messages value == [ ]
      &&
        (sourceOf value "sini.blade").relay == {
          hub = id.zhub;
          leaf = id.blade;
          address = "10.0.0.26:7788";
          inherit ca;
        }
      && builtins.elem (triple id.zhub id.blade) (routesOf value "sini.zhub")
      && !(builtins.elem (triple id.ahub id.blade) (routesOf value "sini.ahub"));
  }
  {
    name = "RS-9 observeHub wins over relayedBy";
    ok =
      (sourceOf (with' (hubOrder [
        "sini.zhub"
        "sini.ahub"
        "sini.far"
        "sini.cortex"
      ]) { nodes."sini.blade".observeHub = "sini.ahub"; }) "sini.blade").relay.hub == id.ahub;
  }
  {
    name = "RS-9 observeHub is ignored for a direct node";
    ok =
      sourceOf (with' lan { nodes."sini.cortex".observeHub = "sini.axon"; }) "sini.cortex" == {
        node = "sini.cortex";
        address = "10.0.0.1:7788";
        identity = id.cortex;
        inherit ca;
      };
  }
  {
    # The collector's declared order picks tailnet; the node's sorted keys would pick lan.
    name = "RS-9 networks: the collector's declared network order picks the address";
    ok =
      (sourceOf (with' fx.base {
        nodes.${c}.networks = [
          "tailnet"
          "lan"
        ];
        nodes."sini.axon".addresses.tailnet = "axon.tail.example:7788";
      }) "sini.axon").address == "axon.tail.example:7788";
  }
  {
    # A second collector relays cortex through axon while cortex stays the hub for the first.
    name = "RS-9 a node that is both hub and relayed carries both switches and one routes list";
    ok =
      reverse (with' lan {
        nodes."vic.collector" = {
          kind = "collector";
          owner = "sini";
          networks = [ "tailnet" ];
        };
        nodes."sini.axon".addresses.tailnet = "axon.tail.example:7788";
        nodes."sini.patch".addresses.tailnet = "patch.tail.example:7788";
        nodes."sini.cortex".observeHub = "sini.axon";
        grants."sini.cortex"."vic.collector".allow = [ "observe" ];
        grants."sini.axon"."vic.collector".allow = [ "observe" ];
      }) "sini.cortex" == {
        hub_enabled = true;
        leaf_enabled = true;
        routes = [
          (triple id.cortex id.blade)
          {
            hub = id.axon;
            leaf = id.cortex;
            collector = id.vic;
          }
          (triple id.cortex id.patch)
          (triple id.cortex id.gateway)
        ];
      };
  }

  # F9a
  (expectF9 "RS-9 F9a networks on a node" "F9a:" [ "'sini.cortex'" ] (
    with' lan { nodes."sini.cortex".networks = [ "lan" ]; }
  ))
  (expectF9 "RS-9 F9a empty network name" "F9a:" [ "'${c}'" "empty" ] (withNetworks fx.base [ "" ]))
  (expectF9 "RS-9 F9a duplicate network name" "F9a:" [ "'${c}'" "duplicate" ] (
    withNetworks fx.base [
      "lan"
      "lan"
    ]
  ))

  # F9b: names the collector, the node and both network lists.
  (expectF9 "RS-9 F9b node with no shared network and no reachable hub" "F9b:" [
    "'${c}'"
    "'sini.cortex'"
    "collector: [ \"wan\" ]"
    "node: [ \"lan\" ]"
  ] (withNetworks fx.base [ "wan" ]))
  (expectF9 "RS-9 F9b relayed node whose relayedBy hubs are all unreachable" "F9b:" [
    "'${c}'"
    "'sini.blade'"
    "relayedBy [ \"sini.cortex\" ]"
  ] (withNetworks fx.base [ "wan" ]))
  (expectF9 "RS-9 F9b leaf whose relay hub is unreachable" "F9b:" [
    "'${c}'"
    "'xmsg-gateway.leaves'"
  ] (withNetworks fx.base [ "wan" ]))
  # D4: an observeHub the collector cannot reach directly.
  (expectF9 "RS-9 F9b observeHub not directly reachable" "F9b:"
    [ "'${c}'" "'sini.blade'" "'sini.far'" ]
    (
      with' (hubOrder [
        "sini.zhub"
        "sini.ahub"
        "sini.far"
        "sini.cortex"
      ]) { nodes."sini.blade".observeHub = "sini.far"; }
    )
  )

  # F9c: one arm per clause; each flag on its own (D6).
  # sini.patch carries no flag, so its only F9c message is the bare observe clause.
  (expectF9 "RS-9 F9c hub lacks observe" "F9c:"
    [ "'${c}'" "'sini.patch'" "'sini.cortex'" "lacks observe" ]
    (
      lan
      // {
        grants = lan.grants // {
          "sini.cortex" = builtins.removeAttrs lan.grants."sini.cortex" [ c ];
        };
      }
    )
  )
  (expectF9 "RS-9 F9c an acceptRelayed hub that is not a node" "F9c:" [ "'sini.blade'" "not a node" ]
    (
      with' lan {
        nodes."xmsg-gateway.leaves".addresses.lan = "10.0.0.50:7788";
        nodes."sini.blade".acceptRelayed = [
          "xmsg-gateway.leaves"
          "sini.cortex"
        ];
      }
    )
  )
  (expectF9 "RS-9 F9c hub lacks executor_observe the node grants" "F9c:"
    [
      "'sini.blade'"
      "executor_observe"
    ]
    (
      with' lan {
        grants."sini.blade".${c}.allow = [
          "observe"
          "executor_observe"
        ];
      }
    )
  )
  (expectF9 "RS-9 F9c hub lacks observeTranscript the node grants" "F9c:" [
    "'sini.blade'"
    "observeTranscript"
  ] (with' lan { grants."sini.cortex".${c}.observeTranscript = false; }))
  (expectF9 "RS-9 F9c hub lacks observeLabels the node grants" "F9c:"
    [ "'sini.patch'" "observeLabels" ]
    (
      with' lan {
        grants."sini.cortex".${c}.observeLabels = false;
        grants."sini.patch".${c}.observeLabels = true;
      }
    )
  )
  (expectF9 "RS-9 F9c hub lacks observePublic the node grants" "F9c:" [
    "'sini.patch'"
    "observePublic"
  ] (with' lan { grants."sini.patch".${c}.observePublic = true; }))
  (expectF9 "RS-9 F9c hub not peered both ways" "F9c:" [ "'sini.blade'" "'sini.lone'" "peering" ] (
    with' lan {
      nodes."sini.lone".address = "lone.ts.example:7788";
      nodes."sini.lone".addresses.lan = "10.0.0.9:7788";
      grants."sini.lone".${c} = {
        allow = [ "observe" ];
        observeTranscript = true;
      };
      nodes."sini.blade".observeHub = "sini.lone";
    }
  ))
  (expectF9 "RS-9 F9c hub of another owner" "F9c:" [ "'sini.blade'" "'bob.hub'" "owner" ] (
    with' lan {
      nodes."bob.hub".address = "bobhub.ts.example:7788";
      nodes."bob.hub".addresses.lan = "10.0.0.10:7788";
      grants."bob.hub"."sini.blade".allow = [ "send" ];
      grants."sini.blade"."bob.hub".allow = [ "send" ];
      nodes."sini.blade".observeHub = "bob.hub";
    }
  ))

  # F9d: a relayed node's collector entry would carry `from`.
  (expectF9 "RS-9 F9d relayed node with a collector from" "F9d:" [ "'${c}'" "'sini.blade'" ] (
    with' lan { nodes.${c}.from = [ "10.0.0.0/8" ]; }
  ))
  (expectF9 "RS-9 F9d relayed leaf with a collector from" "F9d:" [
    "'${c}'"
    "'xmsg-gateway.leaves'"
  ] (with' lan { nodes.${c}.from = [ "10.0.0.0/8" ]; }))

  # F9e
  (expectF9 "RS-9 F9e observeHub on a leaf" "F9e:" [ "'xmsg-gateway.leaves'" ] (
    with' lan { nodes."xmsg-gateway.leaves".observeHub = "sini.cortex"; }
  ))
  (expectF9 "RS-9 F9e observeHub names an undeclared node" "F9e:" [ "'sini.blade'" "'sini.ghost'" ] (
    with' lan { nodes."sini.blade".observeHub = "sini.ghost"; }
  ))
  (expectF9 "RS-9 F9e observeHub names a non-node" "F9e:" [ "'sini.blade'" "'xmsg-gateway.leaves'" ] (
    with' lan { nodes."sini.blade".observeHub = "xmsg-gateway.leaves"; }
  ))
  (expectF9 "RS-9 F9e observeHub names the node itself" "F9e:" [ "'sini.blade'" "itself" ] (
    with' lan { nodes."sini.blade".observeHub = "sini.blade"; }
  ))

  # F9f: a correct derivation never sets the bit, so the census is fed a planted rendering.
  {
    name = "RS-9 F9f planted leaf = true on a non-leaf entry is refused";
    ok =
      let
        peers = fleet.peersRenderedFor {
          fleet = lan;
          self = "sini.cortex";
        };
      in
      lib.any (m: lib.hasPrefix "F9f:" m && lib.hasInfix "'sini.blade'" m) (
        fleet.leafBitCensus {
          fleet = lan;
          self = "sini.cortex";
          peers = peers // {
            "sini.blade" = peers."sini.blade" // {
              leaf = true;
            };
          };
        }
      );
  }
]
