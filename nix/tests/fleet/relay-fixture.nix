# Derived observation routing fixture: a lan hub (cortex), a direct lan node (axon), two
# tailnet-only nodes that accept cortex's relayed messages (blade, patch), and a relayed leaf.
# `multiHub` adds three more hubs that each relay a leaf's messages to blade.
{ lib }:
let
  mesh = [
    "send"
    "reply"
    "list"
  ];
  observe = {
    allow = [ "observe" ];
  };
  hubObserve = {
    allow = [ "observe" ];
    observeLabels = true;
    observeTranscript = true;
  };
  leafLink = hub: leaf: {
    grants.${hub}.${leaf} = {
      mailbox = true;
      allow = mesh;
    };
    grants.${leaf}.${hub}.allow = mesh;
  };

  base = lib.foldl lib.recursiveUpdate { } [
    {
      trustDomain = "example.org";
      ca = "/etc/xmsg/ca/root.crt";
      nodes = {
        "sini.cortex" = {
          address = "cortex.ts.example:7788";
          addresses.lan = "10.0.0.1:7788";
        };
        "sini.axon" = {
          address = "axon.ts.example:7788";
          addresses.lan = "10.0.0.3:7788";
        };
        "sini.blade" = {
          address = "blade.ts.example:7788";
          addresses.tailnet = "blade.ts.example:7788";
          acceptRelayed = [ "sini.cortex" ];
        };
        "sini.patch" = {
          address = "patch.ts.example:7788";
          acceptRelayed = [ "sini.cortex" ];
        };
        "xmsg-gateway.leaves" = {
          kind = "leaf";
          owner = "sini";
        };
        "sini.collector".kind = "collector";
      };
      meshes = [
        {
          members = [
            "sini.cortex"
            "sini.axon"
            "sini.blade"
            "sini.patch"
          ];
          allow = mesh;
        }
      ];
      grants = {
        "sini.cortex"."sini.collector" = hubObserve;
        "sini.axon"."sini.collector" = observe;
        "sini.blade"."sini.collector" = {
          allow = [ "observe" ];
          observeTranscript = true;
        };
        "sini.patch"."sini.collector" = observe;
        "xmsg-gateway.leaves"."sini.collector" = observe;
      };
      relays."xmsg-gateway.leaves" = {
        via = "sini.cortex";
        to = [
          "sini.blade"
          "sini.patch"
        ];
      };
    }
    (leafLink "sini.cortex" "xmsg-gateway.leaves")
  ];

  # Hubs zhub and ahub reach lan; far reaches only the tailnet. Each relays one leaf to blade,
  # so F7 requires all four hubs (cortex included) in blade's acceptRelayed, in any order.
  extraHub = hub: leaf: lanAddr: [
    {
      nodes.${hub} = {
        address = "${lib.removePrefix "sini." hub}.ts.example:7788";
      }
      // lib.optionalAttrs (lanAddr != null) { addresses.lan = lanAddr; };
      nodes.${leaf} = {
        kind = "leaf";
        owner = "sini";
      };
      grants = lib.optionalAttrs (lanAddr != null) { ${hub}."sini.collector" = hubObserve; };
      relays.${leaf} = {
        via = hub;
        to = [ "sini.blade" ];
      };
    }
    (leafLink hub leaf)
  ];
  multiHub =
    lib.foldl lib.recursiveUpdate base (
      extraHub "sini.zhub" "z-gw.leaves" "10.0.0.26:7788"
      ++ extraHub "sini.ahub" "a-gw.leaves" "10.0.0.27:7788"
      ++ extraHub "sini.far" "f-gw.leaves" null
    )
    // {
      meshes = [
        {
          members = [
            "sini.cortex"
            "sini.axon"
            "sini.blade"
            "sini.patch"
            "sini.zhub"
            "sini.ahub"
            "sini.far"
          ];
          allow = mesh;
        }
      ];
    };
in
{
  inherit base multiHub;
  # P8's consumer shape: an `addresses` that throws when forced (`builtins.head` of an empty list).
  nullThrowing = lib.recursiveUpdate base {
    nodes."sini.patch".addresses.lan = builtins.head [ ];
  };
  viewers = [
    "sini.cortex"
    "sini.axon"
    "sini.blade"
    "sini.patch"
    "xmsg-gateway.leaves"
  ];
}
