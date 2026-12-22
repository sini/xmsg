{
  pkgs,
  lib,
  fleet,
  homeManagerModule,
  nixosModule,
}:
let
  baseFleet = {
    trustDomain = "example.org";
    ca = "/etc/xmsg/ca/root.crt";
    nodes = {
      "alice.hub" = {
        address = "hub.example.net:7788";
        addresses.lan = "10.0.0.2:7788";
      };
      "alice.laptop" = {
        address = "laptop.example.net:7788";
        acceptRelayed = [ "alice.hub" ];
      };
      "bob.desk" = {
        address = "desk.example.net:7788";
        from = [ "192.0.2.0/24" ];
      };
      "gateway.mcp" = {
        kind = "leaf";
        network = "lan";
        ca = "/etc/xmsg/tls/ca.crt";
      };
      "alice.collector" = {
        kind = "collector";
      };
    };
    meshes = [
      {
        members = [
          "alice.hub"
          "alice.laptop"
        ];
        allow = [
          "send"
          "reply"
          "list"
        ];
      }
      {
        members = [
          "alice.hub"
          "alice.laptop"
          "bob.desk"
        ];
        allow = [
          "send"
          "reply"
          "list"
        ];
      }
    ];
    grants = {
      "alice.hub"."gateway.mcp" = {
        mailbox = true;
        allow = [
          "send"
          "reply"
          "list"
        ];
      };
      "gateway.mcp"."alice.hub" = {
        allow = [
          "send"
          "reply"
          "list"
        ];
      };
      "bob.desk"."alice.laptop" = {
        replace = true;
        allow = [
          "send"
          "reply"
        ];
        targets = [ "inbox" ];
        principals = [ "ci" ];
      };
      "alice.hub"."alice.collector" = {
        allow = [ "observe" ];
      };
      "alice.laptop"."alice.collector" = {
        allow = [ "observe" ];
      };
    };
    relays."gateway.mcp" = {
      via = "alice.hub";
      to = [ "alice.laptop" ];
    };
  };

  nothingGrantedFleet = {
    trustDomain = "example.org";
    ca = "/etc/xmsg/ca/root.crt";
    nodes = {
      "alice.hub" = {
        address = "hub.example.net:7788";
      };
      "carol.x" = {
        address = "x.example.net:7788";
      };
    };
    grants."carol.x"."alice.hub".allow = [ "send" ];
  };

  v6Fleet = {
    trustDomain = "example.org";
    ca = "/etc/xmsg/tls/ca.crt";
    nodes."alice.v6".address = "[::1]:7788";
  };

  # _lib.nix defaultRoute check
  xmsgLib = import ../../modules/_lib.nix { inherit lib; };
  evalPeer =
    cfg:
    (lib.evalModules {
      modules = [
        {
          options.p = lib.mkOption { type = xmsgLib.peerType; };
          config.p = cfg;
        }
      ];
    }).config.p;
  renderedDefault = xmsgLib.renderPeer "h" (evalPeer { });
  renderedRoute = xmsgLib.renderPeer "h" (evalPeer {
    defaultRoute = true;
  });
  # The per-peer option the HM, NixOS and darwin modules type-check must accept every
  # route.allow value lib.fleet renders, including "list" (routed discovery).
  routedListPeer = xmsgLib.renderPeer "h" (evalPeer {
    route = {
      members = [ "alice.laptop" ];
      allow = [
        "send"
        "reply"
        "list"
      ];
    };
  });
  libChecks = [
    {
      name = "renderPeer omits default_route when false";
      ok = !(builtins.hasAttr "default_route" renderedDefault);
    }
    {
      name = "renderPeer emits default_route=true when true";
      ok = (renderedRoute.default_route or null) == true;
    }
    {
      name = "peerType accepts route.allow list and renders it";
      ok = builtins.deepSeq routedListPeer (
        builtins.elem "list" ((routedListPeer.route or { }).allow or [ ])
      );
    }
  ];

  # Positive checks
  goldenChecks = [
    {
      name = "golden alice.hub";
      ok =
        fleet.peersJsonFor {
          fleet = baseFleet;
          self = "alice.hub";
        } == builtins.readFile ../../../tests/vectors/fleet/alice.hub.json;
    }
    {
      name = "golden alice.laptop";
      ok =
        fleet.peersJsonFor {
          fleet = baseFleet;
          self = "alice.laptop";
        } == builtins.readFile ../../../tests/vectors/fleet/alice.laptop.json;
    }
    {
      name = "golden bob.desk";
      ok =
        fleet.peersJsonFor {
          fleet = baseFleet;
          self = "bob.desk";
        } == builtins.readFile ../../../tests/vectors/fleet/bob.desk.json;
    }
    {
      name = "golden gateway.mcp";
      ok =
        fleet.peersJsonFor {
          fleet = baseFleet;
          self = "gateway.mcp";
        } == builtins.readFile ../../../tests/vectors/fleet/gateway.mcp.json;
    }
    {
      name = "golden nothing-granted";
      ok =
        fleet.peersJsonFor {
          fleet = nothingGrantedFleet;
          self = "alice.hub";
        } == builtins.readFile ../../../tests/vectors/fleet/nothing-granted.json;
    }
    {
      name = "collectorSourcesFor";
      ok =
        fleet.collectorSourcesFor {
          fleet = baseFleet;
          self = "alice.collector";
        } == [
          {
            node = "alice.hub";
            address = "hub.example.net:7788";
            identity = "spiffe://example.org/host/hub/user/alice";
            ca = "/etc/xmsg/ca/root.crt";
          }
          {
            node = "alice.laptop";
            address = "laptop.example.net:7788";
            identity = "spiffe://example.org/host/laptop/user/alice";
            ca = "/etc/xmsg/ca/root.crt";
          }
        ];
    }
    {
      name = "reachableFor";
      ok =
        fleet.reachableFor {
          fleet = baseFleet;
          self = "gateway.mcp";
        } == {
          direct = [ "alice.hub" ];
          relayed = [
            {
              via = "alice.hub";
              to = [ "alice.laptop" ];
            }
          ];
        };
    }
    {
      name = "baseFleet clean";
      ok = fleet.check baseFleet == [ ];
    }
    {
      name = "Teams gRPC address renders separately and passes final fleet validation";
      ok =
        let
          configured = baseFleet // {
            nodes = baseFleet.nodes // {
              "alice.hub" = baseFleet.nodes."alice.hub" // {
                grpcAddress = "[::1]:7792";
              };
            };
          };
          self = "alice.laptop";
          original = fleet.peersRenderedFor {
            fleet = baseFleet;
            inherit self;
          };
          rendered = fleet.peersRenderedFor {
            fleet = configured;
            inherit self;
          };
        in
        !(original."alice.hub" ? grpc_address)
        && rendered."alice.hub".grpc_address == "[::1]:7792"
        && rendered."alice.hub".address == original."alice.hub".address
        &&
          fleet.checkFinal {
            value = configured;
            inherit self;
            file = rendered;
          } == [ ];
    }
    {
      name = "Teams gRPC address is refused for a leaf or an invalid port";
      ok =
        let
          changed =
            name: endpoint:
            baseFleet
            // {
              nodes = baseFleet.nodes // {
                ${name} = baseFleet.nodes.${name} // {
                  grpcAddress = endpoint;
                };
              };
            };
        in
        fleet.check (changed "alice.hub" "host:0") != [ ]
        && fleet.check (changed "gateway.mcp" "host:7792") != [ ];
    }
    {
      name = "ipv6 literal [::1]:7788 passes F4a";
      ok = fleet.check v6Fleet == [ ];
    }
    {
      name = "B2 leaf/collector invalid address uses viewer listenPort/address port";
      ok =
        let
          f9000 = baseFleet // {
            nodes = baseFleet.nodes // {
              "alice.hub" = baseFleet.nodes."alice.hub" // {
                address = "hub.example.net:9000";
              };
            };
          };
          f7000 = baseFleet // {
            nodes = baseFleet.nodes // {
              "alice.hub" = baseFleet.nodes."alice.hub" // {
                listenPort = 7000;
              };
            };
          };
          p9000 = fleet.peersRenderedFor {
            fleet = f9000;
            self = "alice.hub";
          };
          p7000 = fleet.peersRenderedFor {
            fleet = f7000;
            self = "alice.hub";
          };
        in
        p9000."gateway.mcp".address == "gateway.mcp.invalid:9000"
        && p9000."alice.collector".address == "alice.collector.invalid:9000"
        && p7000."gateway.mcp".address == "gateway.mcp.invalid:7000";
    }
    {
      name = "N3/N4/N7 second-hub non-relay grant has no forward, no default_route, not in reachableFor.direct";
      ok =
        let
          twoHub = baseFleet // {
            grants = baseFleet.grants // {
              "bob.desk" = (baseFleet.grants."bob.desk" or { }) // {
                "gateway.mcp" = {
                  mailbox = true;
                  allow = [ "list" ];
                };
              };
              "gateway.mcp" = baseFleet.grants."gateway.mcp" // {
                "bob.desk".allow = [ "list" ];
              };
            };
          };
          bobPeers = fleet.peersRenderedFor {
            fleet = twoHub;
            self = "bob.desk";
          };
          gwPeers = fleet.peersRenderedFor {
            fleet = twoHub;
            self = "gateway.mcp";
          };
          gwReach = fleet.reachableFor {
            fleet = twoHub;
            self = "gateway.mcp";
          };
        in
        !(builtins.elem "forward" bobPeers."gateway.mcp".allow)
        && (gwPeers."alice.hub".default_route or false)
        && !(gwPeers."bob.desk".default_route or false)
        && gwReach.direct == [ "alice.hub" ];
    }
    {
      name = "N10 unnormalised allow renders deduplicated in enum order";
      ok =
        let
          fUnnorm = baseFleet // {
            grants = baseFleet.grants // {
              "bob.desk" = (baseFleet.grants."bob.desk" or { }) // {
                "alice.laptop" = {
                  replace = true;
                  allow = [
                    "list"
                    "send"
                    "reply"
                    "send"
                  ];
                };
              };
            };
          };
          p = fleet.peersRenderedFor {
            fleet = fUnnorm;
            self = "bob.desk";
          };
        in
        p."alice.laptop".allow == [
          "send"
          "reply"
          "list"
        ];
    }
    {
      name = "N4 reachableFor on mesh node excludes self";
      ok =
        let
          r = fleet.reachableFor {
            fleet = baseFleet;
            self = "alice.hub";
          };
        in
        !(builtins.elem "alice.hub" r.direct);
    }
    {
      name = "executor rights on a collector observe grant render, in enum order";
      ok =
        let
          f = baseFleet // {
            grants = baseFleet.grants // {
              "alice.hub" = baseFleet.grants."alice.hub" // {
                "alice.collector".allow = [
                  "pane"
                  "observe"
                  "executor_observe"
                  "live_view"
                  "execute"
                  "approve"
                ];
              };
            };
          };
          p = fleet.peersRenderedFor {
            fleet = f;
            self = "alice.hub";
          };
          json = builtins.fromJSON (
            fleet.peersJsonFor {
              fleet = f;
              self = "alice.hub";
            }
          );
          expected = [
            "observe"
            "executor_observe"
            "execute"
            "approve"
            "live_view"
            "pane"
          ];
        in
        fleet.check f == [ ]
        && p."alice.collector".allow == expected
        && json."alice.collector".allow == expected;
    }
    {
      name = "F5 positive control: observeLabels = true on collector observe grant passes";
      ok =
        fleet.check (
          baseFleet
          // {
            grants = baseFleet.grants // {
              "alice.hub" = baseFleet.grants."alice.hub" // {
                "alice.collector" = {
                  allow = [ "observe" ];
                  observeLabels = true;
                };
              };
            };
          }
        ) == [ ];
    }
  ];

  # Fault helper: assert clause prefix appears in check messages.
  expectFault =
    name: prefix: badFleet:
    let
      res = fleet.check badFleet;
      msgs = map (c: c.message) (lib.filter (c: !c.assertion) res);
    in
    {
      inherit name;
      ok = lib.any (m: lib.hasPrefix prefix m) msgs;
    };

  faults = [
    # F1
    (expectFault "F1 undeclared granter" "F1:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "ghost.box"."alice.hub".allow = [ "send" ];
        };
      }
    ))
    (expectFault "F1 undeclared grantee" "F1:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "ghost.box".allow = [ "send" ];
          };
        };
      }
    ))
    (expectFault "F1 undeclared mesh member" "F1:" (
      baseFleet
      // {
        meshes = baseFleet.meshes ++ [
          {
            members = [
              "alice.hub"
              "ghost.box"
            ];
            allow = [ "send" ];
          }
        ];
      }
    ))
    (expectFault "F1 undeclared relay key" "F1:" (
      baseFleet
      // {
        relays = baseFleet.relays // {
          "ghost.leaf".via = "alice.hub";
        };
      }
    ))
    (expectFault "F1 undeclared relay via" "F1:" (
      baseFleet
      // {
        relays = {
          "gateway.mcp" = {
            via = "ghost.hub";
            to = [ "alice.laptop" ];
          };
        };
      }
    ))
    (expectFault "F1 undeclared relay to" "F1:" (
      baseFleet
      // {
        relays = {
          "gateway.mcp" = {
            via = "alice.hub";
            to = [ "ghost.box" ];
          };
        };
      }
    ))
    (expectFault "F1 undeclared acceptRelayed" "F1:" (
      baseFleet
      // {
        nodes = baseFleet.nodes // {
          "alice.laptop" = baseFleet.nodes."alice.laptop" // {
            acceptRelayed = [ "ghost.hub" ];
          };
        };
      }
    ))
    (expectFault "F1 self-grant" "F1:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.hub".allow = [ "send" ];
          };
        };
      }
    ))

    # F2
    (expectFault "F2 identity mismatch" "F2:" (
      baseFleet
      // {
        nodes = baseFleet.nodes // {
          "bob.desk" = baseFleet.nodes."bob.desk" // {
            identity = "spiffe://example.org/host/other/user/bob";
          };
        };
      }
    ))
    (expectFault "F2 node named *.collector" "F2:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.collector" = {
        kind = "node";
        address = "c.example.net:7788";
        identity = "spiffe://example.org/host/collector/user/alice";
      };
    })

    # F3
    (expectFault "F3 duplicate identity" "F3:" (
      baseFleet
      // {
        nodes = baseFleet.nodes // {
          "bob.desk" = baseFleet.nodes."bob.desk" // {
            identity = "spiffe://example.org/host/hub/user/alice";
          };
        };
      }
    ))
    (expectFault "F3 wildcard identity" "F3:" (
      baseFleet
      // {
        nodes = baseFleet.nodes // {
          "bob.desk" = baseFleet.nodes."bob.desk" // {
            identity = "spiffe://example.org/host/*/user/bob";
          };
        };
      }
    ))

    # F4a
    (expectFault "F4a leaf links leaf" "F4a:" (
      baseFleet
      // {
        nodes = baseFleet.nodes // {
          "other.leaf" = {
            kind = "leaf";
          };
        };
        grants = baseFleet.grants // {
          "gateway.mcp" = baseFleet.grants."gateway.mcp" // {
            "other.leaf" = {
              mailbox = true;
              allow = [ "send" ];
            };
          };
        };
      }
    ))
    (expectFault "F4a leaf links collector" "F4a:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "gateway.mcp" = baseFleet.grants."gateway.mcp" // {
            "zed.collector".allow = [ "send" ];
          };
        };
        nodes = baseFleet.nodes // {
          "zed.collector".kind = "collector";
        };
      }
    ))
    (expectFault "F4a leaf links no node" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."lonely.leaf".kind = "leaf";
    })
    (expectFault "F4a node no address" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub" = { };
    })
    (expectFault "F4a address no port" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub".address = "hub.example.net";
    })
    (expectFault "F4a empty host" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub".address = ":7788";
    })
    (expectFault "F4a port 0" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub".address = "h:0";
    })
    (expectFault "F4a port 65536" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub".address = "h:65536";
    })
    (expectFault "F4a oversized port (totality)" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub".address = "h:99999999999999999999";
    })
    (expectFault "F4a non-numeric port" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub".address = "h:http";
    })
    (expectFault "F4a userinfo in host" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub".address = "u@h:7788";
    })
    (expectFault "F4a slash in host" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub".address = "h/x:7788";
    })
    (expectFault "F4a unbracketed ipv6" "F4a:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes."alice.hub".address = "::1:7788";
    })

    # F4b & F4c
    (expectFault "F4b leaf grant without hub mailbox" "F4b:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes = {
        "alice.hub".address = "hub.example.net:7788";
        "gateway.mcp".kind = "leaf";
      };
      grants = {
        "gateway.mcp"."alice.hub".allow = [ "send" ];
        "alice.hub"."gateway.mcp".allow = [ "send" ];
      };
    })
    (expectFault "F4b leaf grant with no hub grant" "F4b:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes = {
        "alice.hub".address = "hub.example.net:7788";
        "gateway.mcp".kind = "leaf";
      };
      grants."gateway.mcp"."alice.hub".allow = [ "send" ];
    })
    (expectFault "F4b relay via hub without mailbox" "F4b:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes = {
        "alice.hub".address = "hub.example.net:7788";
        "bob.desk".address = "bob.example.net:7788";
        "gateway.mcp".kind = "leaf";
      };
      relays."gateway.mcp" = {
        via = "alice.hub";
        to = [ "bob.desk" ];
      };
    })
    (expectFault "F4c leaf grant without mailbox" "F4c:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "gateway.mcp" = {
              mailbox = false;
              allow = [ "send" ];
            };
          };
        };
      }
    ))
    (expectFault "F4c mailbox on non-leaf" "F4c:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              mailbox = true;
              allow = [ "send" ];
            };
          };
        };
      }
    ))

    # F5
    (expectFault "F5 observe cross-user" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "bob.desk" = baseFleet.grants."bob.desk" // {
            "alice.collector".allow = [ "observe" ];
          };
        };
      }
    ))
    (expectFault "F5 observe to non-collector" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.laptop" = {
              replace = true;
              allow = [ "observe" ];
            };
          };
        };
      }
    ))
    (expectFault "F5 observe with send" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.collector".allow = [
              "observe"
              "send"
            ];
          };
        };
      }
    ))
    (expectFault "F5 observe with targets" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.collector" = {
              allow = [ "observe" ];
              targets = [ "inbox" ];
            };
          };
        };
      }
    ))
    (expectFault "F5 observe with principals" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.collector" = {
              allow = [ "observe" ];
              principals = [ "ci" ];
            };
          };
        };
      }
    ))
    (expectFault "F5 same-user send-only to collector" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.collector".allow = [ "send" ];
          };
        };
      }
    ))
    (expectFault "F5 same-user list-only to collector" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.collector".allow = [ "list" ];
          };
        };
      }
    ))
    (expectFault "F5 same-user observe+list to collector" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.collector".allow = [
              "observe"
              "list"
            ];
          };
        };
      }
    ))
    (expectFault "F5 same-user observe+reply to collector" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.collector".allow = [
              "observe"
              "reply"
            ];
          };
        };
      }
    ))
    (expectFault "F5 same-user empty allow to collector" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.collector".allow = [ ];
          };
        };
      }
    ))
    {
      name = "F5 cross-user send to collector names bob.desk, alice.collector and send";
      ok =
        let
          res = fleet.check (
            baseFleet
            // {
              grants = baseFleet.grants // {
                "bob.desk" = (baseFleet.grants."bob.desk" or { }) // {
                  "alice.collector".allow = [ "send" ];
                };
              };
            }
          );
          msgs = map (c: c.message) (lib.filter (c: !c.assertion) res);
        in
        lib.any (
          m:
          lib.hasPrefix "F5:" m
          && lib.hasInfix "bob.desk" m
          && lib.hasInfix "alice.collector" m
          && lib.hasInfix "send" m
        ) msgs;
    }
    {
      name = "F5c same-user observe+send+list to collector names both send and list";
      ok =
        let
          res = fleet.check (
            baseFleet
            // {
              grants = baseFleet.grants // {
                "alice.hub" = baseFleet.grants."alice.hub" // {
                  "alice.collector".allow = [
                    "observe"
                    "send"
                    "list"
                  ];
                };
              };
            }
          );
          msgs = map (c: c.message) (lib.filter (c: !c.assertion) res);
        in
        lib.any (m: lib.hasPrefix "F5:" m && lib.hasInfix "send" m && lib.hasInfix "list" m) msgs;
    }
    {
      name = "D2/B3 unknown op sned in grant allow is an eval error";
      ok =
        !(builtins.tryEval (
          builtins.deepSeq (fleet.check (
            baseFleet
            // {
              grants = baseFleet.grants // {
                "gateway.mcp" = baseFleet.grants."gateway.mcp" // {
                  "alice.hub".allow = [
                    "sned"
                    "reply"
                  ];
                };
              };
            }
          )) true
        )).success;
    }
    {
      name = "D2b unknown op sned in mesh allow is an eval error";
      ok =
        !(builtins.tryEval (
          builtins.deepSeq (fleet.check (
            baseFleet
            // {
              meshes = [
                {
                  members = [
                    "alice.hub"
                    "alice.laptop"
                  ];
                  allow = [
                    "sned"
                    "reply"
                  ];
                }
              ];
            }
          )) true
        )).success;
    }
    {
      name = "N3 mesh mailbox = true is rejected";
      ok =
        !(builtins.tryEval (
          builtins.deepSeq (fleet.check (
            baseFleet
            // {
              meshes = [
                {
                  members = [
                    "alice.hub"
                    "alice.laptop"
                  ];
                  allow = [ "send" ];
                  mailbox = true;
                }
              ];
            }
          )) true
        )).success;
    }
    (expectFault "F5 collector grants something" "F5:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.collector"."alice.hub".allow = [ "send" ];
        };
      }
    ))
    (expectFault "F5 collector as relay via" "F5:" (
      baseFleet
      // {
        relays = {
          "gateway.mcp" = {
            via = "alice.collector";
            to = [ "alice.laptop" ];
          };
        };
      }
    ))
    (expectFault "F5 collector in relay to" "F5:" (
      baseFleet
      // {
        relays = {
          "gateway.mcp" = {
            via = "alice.hub";
            to = [ "alice.collector" ];
          };
        };
      }
    ))

    # F6
    (expectFault "F6 mesh one member" "F6:" (
      baseFleet
      // {
        meshes = [
          {
            members = [ "alice.hub" ];
            allow = [ "send" ];
          }
        ];
      }
    ))
    (expectFault "F6 leaf in mesh" "F6:" (
      baseFleet
      // {
        meshes = baseFleet.meshes ++ [
          {
            members = [
              "alice.hub"
              "gateway.mcp"
            ];
            allow = [ "send" ];
          }
        ];
      }
    ))
    (expectFault "F6 collector in mesh" "F6:" (
      baseFleet
      // {
        meshes = baseFleet.meshes ++ [
          {
            members = [
              "alice.hub"
              "alice.collector"
            ];
            allow = [ "send" ];
          }
        ];
      }
    ))

    # F7
    (expectFault "F7(i) relay without recipient consent (two recipients, bad second)" "F7(i):" (
      baseFleet
      // {
        relays = {
          "gateway.mcp" = {
            via = "alice.hub";
            to = [
              "alice.laptop"
              "bob.desk"
            ];
          };
        };
      }
    ))
    (expectFault "F7(ii) two leaves via one hub with different to" "F7(ii):" (
      baseFleet
      // {
        nodes = baseFleet.nodes // {
          "other.mcp".kind = "leaf";
        };
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "other.mcp" = {
              mailbox = true;
              allow = [
                "send"
                "reply"
                "list"
              ];
            };
          };
        };
        relays = baseFleet.relays // {
          "other.mcp" = {
            via = "alice.hub";
            to = [ "bob.desk" ];
          };
        };
      }
    ))
    (expectFault "F7(iii) G(H,L) without send" "F7(iii):" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "gateway.mcp" = {
              mailbox = true;
              allow = [ "list" ];
            };
          };
        };
      }
    ))
    (expectFault "F7(iii) G(R,H) without send" "F7(iii):" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.laptop" = baseFleet.grants."alice.laptop" // {
            "alice.hub" = {
              replace = true;
              allow = [ "list" ];
            };
          };
        };
      }
    ))
    (expectFault "F7(iii) G(H,R) none (two recipients, bad second)" "F7(iii):" (
      baseFleet
      // {
        nodes = baseFleet.nodes // {
          "bob.desk" = baseFleet.nodes."bob.desk" // {
            acceptRelayed = [ "alice.hub" ];
          };
        };
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              allow = [ "send" ];
              targets = [ ];
            };
          };
          "bob.desk" = (baseFleet.grants."bob.desk" or { }) // {
            "alice.hub".allow = [ "send" ];
          };
        };
        relays = {
          "gateway.mcp" = {
            via = "alice.hub";
            to = [
              "alice.laptop"
              "bob.desk"
            ];
          };
        };
      }
    ))
    (expectFault "F7(iii) G(H,R) targets=[]" "F7(iii):" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "alice.laptop" = {
              replace = true;
              allow = [ "send" ];
              targets = [ ];
            };
          };
        };
      }
    ))
    (expectFault "F7(iii) relay to leaf" "F7(iii):" (
      baseFleet
      // {
        relays = {
          "gateway.mcp" = {
            via = "alice.hub";
            to = [ "gateway.mcp" ];
          };
        };
      }
    ))
    (expectFault "F7(iv) acceptRelayed with no relay to it" "F7(iv):" (
      baseFleet
      // {
        nodes = baseFleet.nodes // {
          "bob.desk" = baseFleet.nodes."bob.desk" // {
            acceptRelayed = [ "alice.hub" ];
          };
        };
      }
    ))
    (expectFault "F7(v) relay key is a node" "F7(v):" (
      baseFleet
      // {
        relays = {
          "bob.desk" = {
            via = "alice.hub";
            to = [ "alice.laptop" ];
          };
        };
      }
    ))

    # F8
    (expectFault "F8 forward in explicit grant" "F8:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              allow = [
                "send"
                "forward"
              ];
            };
          };
        };
      }
    ))
    (expectFault "F8 forward in mesh allow" "F8:" (
      baseFleet
      // {
        meshes = [
          {
            members = [
              "alice.hub"
              "alice.laptop"
            ];
            allow = [
              "send"
              "forward"
            ];
          }
        ];
      }
    ))
    (expectFault "F8 relayed in explicit grant" "F8:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              allow = [
                "send"
                "relayed"
              ];
            };
          };
        };
      }
    ))
    (expectFault "F8 relayed in mesh allow" "F8:" (
      baseFleet
      // {
        meshes = [
          {
            members = [
              "alice.hub"
              "alice.laptop"
            ];
            allow = [
              "send"
              "relayed"
            ];
          }
        ];
      }
    ))
    (expectFault "F8 relay in explicit grant" "F8:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              allow = [
                "send"
                "relay"
              ];
            };
          };
        };
      }
    ))
    (expectFault "F8 relay in mesh allow" "F8:" (
      baseFleet
      // {
        meshes = [
          {
            members = [
              "alice.hub"
              "alice.laptop"
            ];
            allow = [
              "send"
              "relay"
            ];
          }
        ];
      }
    ))
    (expectFault "F8 observeLabels without observe" "F8:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              allow = [ "send" ];
              observeLabels = true;
            };
          };
        };
      }
    ))
    (expectFault "F8 observeTranscript without observe"
      "F8: grant 'alice.hub' -> 'bob.desk' observeTranscript requires observe in allow"
      (
        baseFleet
        // {
          grants = baseFleet.grants // {
            "alice.hub" = baseFleet.grants."alice.hub" // {
              "bob.desk" = {
                replace = true;
                allow = [ "send" ];
                observeTranscript = true;
              };
            };
          };
        }
      )
    )
    (expectFault "F8 observePublic without observe"
      "F8: grant 'alice.hub' -> 'bob.desk' observePublic requires observe in allow"
      (
        baseFleet
        // {
          grants = baseFleet.grants // {
            "alice.hub" = baseFleet.grants."alice.hub" // {
              "bob.desk" = {
                replace = true;
                allow = [ "send" ];
                observePublic = true;
              };
            };
          };
        }
      )
    )
    (expectFault "F8 executor right without observe"
      "F8: grant 'alice.hub' -> 'alice.collector' executor rights require observe in allow"
      (
        baseFleet
        // {
          grants = baseFleet.grants // {
            "alice.hub" = baseFleet.grants."alice.hub" // {
              "alice.collector".allow = [ "executor_observe" ];
            };
          };
        }
      )
    )
    (expectFault "F8 empty target string" "F8:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              allow = [ "send" ];
              targets = [ "" ];
            };
          };
        };
      }
    ))
    (expectFault "F8 empty principal string" "F8:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              allow = [ "send" ];
              principals = [ "" ];
            };
          };
        };
      }
    ))
    (expectFault "F8 retired kind in targets" "F8:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              allow = [ "send" ];
              targets = [ "svc:inbox" ];
            };
          };
        };
      }
    ))
    (expectFault "F8 retired kind in principals" "F8:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "bob.desk" = {
              replace = true;
              allow = [ "send" ];
              principals = [ "session:abc" ];
            };
          };
        };
      }
    ))

    # F9
    (expectFault "F9 conflicting meshes" "F9:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes = {
        "alice.hub".address = "hub.example.net:7788";
        "bob.desk".address = "bob.example.net:7788";
      };
      meshes = [
        {
          members = [
            "alice.hub"
            "bob.desk"
          ];
          allow = [ "send" ];
        }
        {
          members = [
            "alice.hub"
            "bob.desk"
          ];
          allow = [
            "send"
            "reply"
          ];
        }
      ];
    })
    (expectFault "F9 explicit on mesh pair without replace" "F9:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "bob.desk" = {
            "alice.laptop" = {
              allow = [ "send" ];
            };
          };
        };
      }
    ))
    (expectFault "F9 replace on uncovered pair" "F9:" (
      baseFleet
      // {
        grants = baseFleet.grants // {
          "alice.hub" = baseFleet.grants."alice.hub" // {
            "gateway.mcp" = {
              mailbox = true;
              replace = true;
              allow = [ "send" ];
            };
          };
        };
      }
    ))

    # F10
    (expectFault "F10 one-sided grant between same-user nodes" "F10:" {
      trustDomain = "example.org";
      ca = "/etc/xmsg/tls/ca.crt";
      nodes = {
        "alice.hub".address = "hub.example.net:7788";
        "alice.laptop".address = "laptop.example.net:7788";
      };
      grants."alice.hub"."alice.laptop".allow = [ "send" ];
    })
  ];

  # Transparent routing: alice.laptop and the gateway.mcp leaf reach each other through
  # alice.hub, each admitting the other by the route's policy.
  routesFleet = baseFleet // {
    routes."alice.hub".members = [
      "alice.laptop"
      "gateway.mcp"
    ];
  };
  withRoute = r: baseFleet // { routes."alice.hub" = r; };
  routeGolden = self: {
    name = "golden routes ${self}";
    ok =
      fleet.peersJsonFor {
        fleet = routesFleet;
        inherit self;
      } == builtins.readFile ../../../tests/vectors/fleet/routes.${self}.json;
  };
  routeChecks = [
    (routeGolden "alice.hub")
    (routeGolden "alice.laptop")
    (routeGolden "gateway.mcp")
    {
      name = "routes fleet clean";
      ok = fleet.check routesFleet == [ ];
    }
    {
      name = "routes: bob.desk, outside the route, is unchanged";
      ok =
        fleet.peersJsonFor {
          fleet = routesFleet;
          self = "bob.desk";
        } == builtins.readFile ../../../tests/vectors/fleet/bob.desk.json;
    }
    {
      name = "routes: checkFinal accepts the derived rendering";
      ok =
        fleet.checkFinal {
          value = routesFleet;
          self = "alice.laptop";
          file = fleet.peersRenderedFor {
            fleet = routesFleet;
            self = "alice.laptop";
          };
        } == [ ];
    }
    {
      name = "routes: checkFinal V8 refuses a hostOwned route";
      ok = lib.any (c: lib.hasPrefix "checkFinal V8:" c.message) (
        fleet.checkFinal {
          value = routesFleet;
          self = "alice.laptop";
          hostOwned = [ "extra" ];
          file =
            fleet.peersRenderedFor {
              fleet = routesFleet;
              self = "alice.laptop";
            }
            // {
              extra = {
                address = "extra.example.net:7788";
                ca = "/etc/xmsg/ca/root.crt";
                identities = [ "spiffe://example.org/host/extra/user/carol" ];
                routed = true;
              };
            };
        }
      );
    }
    (expectFault "F1 undeclared route member" "F1: undeclared route" (withRoute {
      members = [
        "alice.laptop"
        "ghost.box"
      ];
    }))
    (expectFault "F11 hub must be a node" "F11: route hub" (
      baseFleet
      // {
        routes."gateway.mcp".members = [
          "alice.hub"
          "alice.laptop"
        ];
      }
    ))
    (expectFault "F11 cross-owner member"
      "F11: route 'alice.hub' member 'bob.desk' belongs to another owner"
      (withRoute {
        members = [
          "alice.laptop"
          "bob.desk"
        ];
      })
    )
    (expectFault "F11 collector member" "F11: route 'alice.hub' member 'alice.collector' is a collector"
      (withRoute {
        members = [
          "alice.laptop"
          "alice.collector"
        ];
      })
    )
    (expectFault "F11 hub as member" "F11: route 'alice.hub' lists its hub" (withRoute {
      members = [
        "alice.hub"
        "alice.laptop"
      ];
    }))
    (expectFault "F11 one member" "F11: route 'alice.hub' must have at least 2 members" (withRoute {
      members = [ "alice.laptop" ];
    }))
    (expectFault "F11 unlinked member" "F11: route 'alice.hub' member 'alice.spare' needs" (
      routesFleet
      // {
        nodes = routesFleet.nodes // {
          "alice.spare".address = "spare.example.net:7788";
        };
        routes."alice.hub".members = [
          "alice.laptop"
          "alice.spare"
        ];
      }
    ))
    (expectFault "F11 retired principal" "F8: route 'alice.hub'" (withRoute {
      members = [
        "alice.laptop"
        "gateway.mcp"
      ];
      principals = [ "svc:x" ];
    }))
  ];

  # No-bypass throw checks (tryEval + deepSeq)
  badFleet = baseFleet // {
    grants = baseFleet.grants // {
      "ghost.box"."alice.hub".allow = [ "send" ];
    };
  };
  noBypass = name: r: {
    inherit name;
    ok = !(builtins.tryEval (builtins.deepSeq r r)).success;
  };
  noBypassChecks = [
    (noBypass "no-bypass peersFor" (
      fleet.peersFor {
        fleet = badFleet;
        self = "alice.hub";
      }
    ))
    (noBypass "no-bypass peersRenderedFor" (
      fleet.peersRenderedFor {
        fleet = badFleet;
        self = "alice.hub";
      }
    ))
    (noBypass "no-bypass peersJsonFor" (
      fleet.peersJsonFor {
        fleet = badFleet;
        self = "alice.hub";
      }
    ))
    (noBypass "no-bypass collectorSourcesFor" (
      fleet.collectorSourcesFor {
        fleet = badFleet;
        self = "alice.collector";
      }
    ))
    (noBypass "no-bypass reachableFor" (
      fleet.reachableFor {
        fleet = badFleet;
        self = "gateway.mcp";
      }
    ))
  ];

  relayDerivedChecks = import ./relay-derived.nix { inherit lib fleet; };

  u2Checks = import ./u2.nix {
    inherit
      pkgs
      lib
      fleet
      homeManagerModule
      nixosModule
      baseFleet
      ;
  };

  serviceAndLeafObserveFleet = {
    trustDomain = "example.org";
    ca = "/etc/xmsg/ca/root.crt";
    nodes = {
      "sini.cortex" = {
        address = "cortex.example.net:7788";
      };
      "matrix-xmsg.bitstream" = {
        address = "bitstream.example.net:7788";
        owner = "sini";
      };
      "xmsg-gateway.leaves" = {
        kind = "leaf";
        owner = "sini";
      };
      "genie-guard.leaves" = {
        kind = "leaf";
        owner = "sini";
      };
      "sini.collector" = {
        kind = "collector";
      };
      "other.node" = {
        address = "other.example.net:7788";
      };
    };
    grants = {
      "sini.cortex"."xmsg-gateway.leaves" = {
        mailbox = true;
        allow = [
          "send"
          "reply"
          "list"
        ];
      };
      "sini.cortex"."genie-guard.leaves" = {
        mailbox = true;
        allow = [
          "send"
          "reply"
          "list"
        ];
      };
      "xmsg-gateway.leaves"."sini.cortex" = {
        allow = [
          "send"
          "reply"
          "list"
        ];
      };
      "genie-guard.leaves"."sini.cortex" = {
        allow = [
          "send"
          "reply"
          "list"
        ];
      };
      "matrix-xmsg.bitstream"."sini.collector" = {
        allow = [ "observe" ];
      };
      "xmsg-gateway.leaves"."sini.collector" = {
        allow = [ "observe" ];
      };
      "genie-guard.leaves"."sini.collector" = {
        allow = [ "observe" ];
        observeLabels = true;
      };
    };
    relays = {
      "xmsg-gateway.leaves" = {
        via = "sini.cortex";
        to = [ ];
      };
      "genie-guard.leaves" = {
        via = "sini.cortex";
        to = [ ];
      };
    };
  };

  serviceAndLeafObserveChecks = [
    {
      name = "F5 owner-of-service and leaf observe grants pass fleet.check";
      ok = fleet.check serviceAndLeafObserveFleet == [ ];
    }
    (expectFault "F5 foreign-owner service node refused"
      "F5: grant 'other-svc.bitstream' -> collector 'sini.collector' must be from a node of 'sini'"
      (
        serviceAndLeafObserveFleet
        // {
          nodes = serviceAndLeafObserveFleet.nodes // {
            "other-svc.bitstream" = {
              address = "other-svc.example.net:7788";
              owner = "other";
            };
          };
          grants = serviceAndLeafObserveFleet.grants // {
            "other-svc.bitstream"."sini.collector".allow = [ "observe" ];
          };
        }
      )
    )
    (expectFault "F5 unowned service node refused"
      "F5: grant 'matrix-xmsg.bitstream' -> collector 'sini.collector' must be from a node of 'sini'"
      (
        serviceAndLeafObserveFleet
        // {
          nodes = serviceAndLeafObserveFleet.nodes // {
            "matrix-xmsg.bitstream" = {
              address = "bitstream.example.net:7788";
            };
          };
        }
      )
    )
    (expectFault "F5 foreign-owner leaf refused"
      "F5: grant 'xmsg-gateway.leaves' -> collector 'sini.collector' must be from a node of 'sini'"
      (
        serviceAndLeafObserveFleet
        // {
          nodes = serviceAndLeafObserveFleet.nodes // {
            "xmsg-gateway.leaves" = {
              kind = "leaf";
              owner = "other";
            };
          };
        }
      )
    )
    (expectFault "F5 foreign-hub relaying sini-owned leaf refused"
      "F5: grant 'xmsg-gateway.leaves' -> collector 'sini.collector' is relayed via 'other.node' which is not owned by 'sini'"
      (
        serviceAndLeafObserveFleet
        // {
          grants = serviceAndLeafObserveFleet.grants // {
            "other.node"."xmsg-gateway.leaves" = {
              mailbox = true;
              allow = [
                "send"
                "reply"
                "list"
              ];
            };
            "xmsg-gateway.leaves" = {
              "other.node".allow = [
                "send"
                "reply"
                "list"
              ];
              "sini.collector".allow = [ "observe" ];
            };
          };
          relays = serviceAndLeafObserveFleet.relays // {
            "xmsg-gateway.leaves" = {
              via = "other.node";
              to = [ ];
            };
          };
        }
      )
    )
    (expectFault "F5 alice-owned hub relaying unowned leaf refused"
      "F5: grant 'alice-leaf.leaves' -> collector 'sini.collector' must be from a node of 'sini'"
      (
        serviceAndLeafObserveFleet
        // {
          nodes = serviceAndLeafObserveFleet.nodes // {
            "alice.hub".address = "alice.example.net:7788";
            "alice-leaf.leaves".kind = "leaf";
          };
          grants = serviceAndLeafObserveFleet.grants // {
            "alice.hub"."alice-leaf.leaves" = {
              mailbox = true;
              allow = [
                "send"
                "reply"
                "list"
              ];
            };
            "alice-leaf.leaves" = {
              "alice.hub".allow = [
                "send"
                "reply"
                "list"
              ];
              "sini.collector".allow = [ "observe" ];
            };
          };
          relays = serviceAndLeafObserveFleet.relays // {
            "alice-leaf.leaves" = {
              via = "alice.hub";
              to = [ ];
            };
          };
        }
      )
    )
    {
      name = "F5 unowned leaf behind same-owner hub accepted";
      ok =
        fleet.check (
          serviceAndLeafObserveFleet
          // {
            nodes = serviceAndLeafObserveFleet.nodes // {
              "unowned-leaf.leaves".kind = "leaf";
            };
            grants = serviceAndLeafObserveFleet.grants // {
              "sini.cortex" = serviceAndLeafObserveFleet.grants."sini.cortex" // {
                "unowned-leaf.leaves" = {
                  mailbox = true;
                  allow = [
                    "send"
                    "reply"
                    "list"
                  ];
                };
              };
              "unowned-leaf.leaves" = {
                "sini.cortex".allow = [
                  "send"
                  "reply"
                  "list"
                ];
                "sini.collector".allow = [ "observe" ];
              };
            };
            relays = serviceAndLeafObserveFleet.relays // {
              "unowned-leaf.leaves" = {
                via = "sini.cortex";
                to = [ ];
              };
            };
          }
        ) == [ ];
    }
    {
      name = "leaf observe grant derives hub reverse_observe";
      ok =
        fleet.reverseObserveFor {
          fleet = serviceAndLeafObserveFleet;
          self = "sini.cortex";
        } == {
          hub_enabled = true;
          routes = [
            {
              hub = "spiffe://example.org/host/cortex/user/sini";
              leaf = "spiffe://example.org/ns/leaves/sa/genie-guard";
              collector = "spiffe://example.org/host/collector/user/sini";
            }
            {
              hub = "spiffe://example.org/host/cortex/user/sini";
              leaf = "spiffe://example.org/ns/leaves/sa/xmsg-gateway";
              collector = "spiffe://example.org/host/collector/user/sini";
            }
          ];
        };
    }
    {
      name = "leaf observe grant derives leaf reverse_observe";
      ok =
        fleet.reverseObserveFor {
          fleet = serviceAndLeafObserveFleet;
          self = "xmsg-gateway.leaves";
        } == {
          leaf_enabled = true;
          routes = [
            {
              hub = "spiffe://example.org/host/cortex/user/sini";
              leaf = "spiffe://example.org/ns/leaves/sa/xmsg-gateway";
              collector = "spiffe://example.org/host/collector/user/sini";
            }
          ];
        };
    }
    {
      name = "leaf observe grant derives collector peer entry on hub";
      ok =
        let
          hubPeers = fleet.peersRenderedFor {
            fleet = serviceAndLeafObserveFleet;
            self = "sini.cortex";
          };
        in
        builtins.hasAttr "sini.collector" hubPeers
        && hubPeers."sini.collector".allow == [ "observe" ]
        && (hubPeers."sini.collector".observe_labels or false) == true;
    }
    {
      name = "leaf observe grant derives wrapped peersJsonFor on hub";
      ok =
        let
          hubWrapped = builtins.fromJSON (
            fleet.peersJsonFor {
              fleet = serviceAndLeafObserveFleet;
              self = "sini.cortex";
            }
          );
        in
        builtins.hasAttr "peers" hubWrapped
        && builtins.hasAttr "reverse_observe" hubWrapped
        && hubWrapped.reverse_observe.hub_enabled == true
        && builtins.length hubWrapped.reverse_observe.routes == 2;
    }
    {
      name = "leaf and service observe grants derive collectorSourcesFor";
      ok =
        fleet.collectorSourcesFor {
          fleet = serviceAndLeafObserveFleet;
          self = "sini.collector";
        } == [
          {
            node = "genie-guard.leaves";
            outbound_only = true;
            relay = {
              hub = "spiffe://example.org/host/cortex/user/sini";
              leaf = "spiffe://example.org/ns/leaves/sa/genie-guard";
              address = "cortex.example.net:7788";
              ca = "/etc/xmsg/ca/root.crt";
            };
          }
          {
            node = "matrix-xmsg.bitstream";
            address = "bitstream.example.net:7788";
            identity = "spiffe://example.org/host/bitstream/user/matrix-xmsg";
            ca = "/etc/xmsg/ca/root.crt";
          }
          {
            node = "xmsg-gateway.leaves";
            outbound_only = true;
            relay = {
              hub = "spiffe://example.org/host/cortex/user/sini";
              leaf = "spiffe://example.org/ns/leaves/sa/xmsg-gateway";
              address = "cortex.example.net:7788";
              ca = "/etc/xmsg/ca/root.crt";
            };
          }
        ];
    }
  ];

  # A reply-only leaf with no relay entry names its observation hub with `observeHub`.
  observeHubLeafFleet = {
    trustDomain = "example.org";
    ca = "/etc/xmsg/ca/root.crt";
    nodes = {
      "alice.hub".address = "hub.example.net:7788";
      "alice.desk".address = "desk.example.net:7788";
      "bob.node".address = "bob.example.net:7788";
      "alice.collector".kind = "collector";
      "guard.leaves" = {
        kind = "leaf";
        observeHub = "alice.hub";
      };
    };
    grants = {
      "alice.hub"."guard.leaves" = {
        mailbox = true;
        allow = [ "reply" ];
        targets = [ "guard" ];
      };
      "guard.leaves" = {
        "alice.hub".allow = [ "reply" ];
        "alice.collector".allow = [ "observe" ];
      };
    };
  };
  withLeaf =
    v:
    observeHubLeafFleet
    // {
      nodes = observeHubLeafFleet.nodes // {
        "guard.leaves" = observeHubLeafFleet.nodes."guard.leaves" // v;
      };
    };
  # Messages of `fleet.check`; a cell that throws reads as a failure, not an aborted suite.
  checkMsgs = value: map (c: c.message) (fleet.check value);
  tryOk =
    v:
    let
      r = builtins.tryEval v;
    in
    r.success && r.value;
  hubId = "spiffe://example.org/host/hub/user/alice";
  guardId = "spiffe://example.org/ns/leaves/sa/guard";
  guardTriple = {
    hub = hubId;
    leaf = guardId;
    collector = "spiffe://example.org/host/collector/user/alice";
  };
  observeHubPeers = fleet.peersFor {
    fleet = observeHubLeafFleet;
    self = "alice.hub";
  };
  observeHubLeafChecks = [
    {
      name = "C1 observeHub on a reply-only leaf passes fleet.check";
      ok = tryOk (checkMsgs observeHubLeafFleet == [ ]);
    }
    {
      name = "C2 observeHub leaf derives its collector source and reverse_observe on hub and leaf";
      ok = tryOk (
        fleet.collectorSourcesFor {
          fleet = observeHubLeafFleet;
          self = "alice.collector";
        } == [
          {
            node = "guard.leaves";
            outbound_only = true;
            relay = {
              hub = hubId;
              leaf = guardId;
              address = "hub.example.net:7788";
              ca = "/etc/xmsg/ca/root.crt";
            };
          }
        ]
        &&
          fleet.reverseObserveFor {
            fleet = observeHubLeafFleet;
            self = "alice.hub";
          } == {
            hub_enabled = true;
            routes = [ guardTriple ];
          }
        &&
          fleet.reverseObserveFor {
            fleet = observeHubLeafFleet;
            self = "guard.leaves";
          } == {
            leaf_enabled = true;
            routes = [ guardTriple ];
          }
      );
    }
    {
      name = "C3 observeHub leaf puts an observe-only collector entry on its hub";
      ok = tryOk ((observeHubPeers."alice.collector".allow or null) == [ "observe" ]);
    }
    {
      name = "C4 observeHub adds no messaging right to the hub's leaf entry";
      ok = tryOk ((observeHubPeers."guard.leaves".allow or null) == [ "reply" ]);
    }
    {
      name = "C5 observeHub owned by another user is refused by the F5 hub-owner rule";
      ok = tryOk (
        checkMsgs (
          withLeaf {
            owner = "alice";
            observeHub = "bob.node";
          }
          // {
            grants = observeHubLeafFleet.grants // {
              "bob.node"."guard.leaves" = {
                mailbox = true;
                allow = [ "reply" ];
              };
              "guard.leaves" = observeHubLeafFleet.grants."guard.leaves" // {
                "bob.node".allow = [ "reply" ];
              };
            };
          }
        ) == [
          "F5: grant 'guard.leaves' -> collector 'alice.collector' is relayed via 'bob.node' which is not owned by 'alice'"
        ]
      );
    }
    {
      name = "C6 observeHub naming a hub not peered both ways is refused";
      ok = tryOk (
        checkMsgs (withLeaf {
          observeHub = "alice.desk";
        }) == [
          "F9e: observeHub of leaf 'guard.leaves' names 'alice.desk', which is not peered with it both ways"
        ]
      );
    }
    {
      name = "C7 a leaf with both observeHub and a relay entry is refused";
      ok = tryOk (
        builtins.elem
          "F9e: leaf 'guard.leaves' sets observeHub and has a relay; the relay's hub is its observation hub"
          (
            checkMsgs (
              observeHubLeafFleet
              // {
                relays."guard.leaves" = {
                  via = "alice.hub";
                  to = [ ];
                };
              }
            )
          )
      );
    }
    (expectFault "F9e observeHub of a leaf names an undeclared hub"
      "F9e: observeHub of 'guard.leaves' names undeclared 'nobody.node'"
      (withLeaf {
        observeHub = "nobody.node";
      })
    )
    (expectFault "F9e observeHub of a leaf names a non-node"
      "F9e: observeHub of 'guard.leaves' names non-node 'alice.collector' (collector)"
      (withLeaf {
        observeHub = "alice.collector";
      })
    )
  ];

  # A transcript grant renders `observe_transcript` on the leaf's and on its hub's collector entry.
  transcriptFleet = serviceAndLeafObserveFleet // {
    grants = serviceAndLeafObserveFleet.grants // {
      "genie-guard.leaves" = serviceAndLeafObserveFleet.grants."genie-guard.leaves" // {
        "sini.collector" = {
          allow = [ "observe" ];
          observeTranscript = true;
        };
      };
      "matrix-xmsg.bitstream"."sini.collector" = {
        allow = [ "observe" ];
        observeTranscript = true;
      };
    };
  };
  collectorEntry =
    value: self:
    (fleet.peersRenderedFor {
      fleet = value;
      inherit self;
    })."sini.collector";
  transcriptChecks = [
    {
      name = "observeTranscript grant passes fleet.check";
      ok = fleet.check transcriptFleet == [ ];
    }
    {
      name = "observeTranscript renders observe_transcript on direct, leaf and hub entries";
      ok =
        map (self: (collectorEntry transcriptFleet self).observe_transcript or null) [
          "matrix-xmsg.bitstream"
          "genie-guard.leaves"
          "sini.cortex"
        ] == [
          true
          true
          true
        ];
    }
    {
      name = "observe_transcript is absent without observeTranscript";
      ok =
        map (self: (collectorEntry serviceAndLeafObserveFleet self) ? observe_transcript) [
          "matrix-xmsg.bitstream"
          "genie-guard.leaves"
          "sini.cortex"
        ] == [
          false
          false
          false
        ];
    }
    {
      name = "checkFinal accepts the derived observe_transcript rendering";
      ok =
        fleet.checkFinal {
          value = transcriptFleet;
          self = "matrix-xmsg.bitstream";
          file = fleet.peersRenderedFor {
            fleet = transcriptFleet;
            self = "matrix-xmsg.bitstream";
          };
        } == [ ];
    }
  ];

  publicOverridesFleet = serviceAndLeafObserveFleet // {
    grants = serviceAndLeafObserveFleet.grants // {
      "genie-guard.leaves" = serviceAndLeafObserveFleet.grants."genie-guard.leaves" // {
        "sini.collector" = {
          allow = [ "observe" ];
          observePublicOverrides = true;
        };
      };
      "matrix-xmsg.bitstream"."sini.collector" = {
        allow = [ "observe" ];
        observePublicOverrides = true;
      };
    };
  };
  publicOverridesChecks = [
    {
      name = "observePublicOverrides grant passes fleet.check";
      ok = fleet.check publicOverridesFleet == [ ];
    }
    {
      name = "observePublicOverrides renders observe_public_overrides on direct and leaf entries, not hub";
      ok =
        map (self: (collectorEntry publicOverridesFleet self).observe_public_overrides or null) [
          "matrix-xmsg.bitstream"
          "genie-guard.leaves"
          "sini.cortex"
        ] == [
          true
          true
          null
        ];
    }
    {
      name = "observe_public_overrides is absent without observePublicOverrides";
      ok =
        map (self: (collectorEntry serviceAndLeafObserveFleet self) ? observe_public_overrides) [
          "matrix-xmsg.bitstream"
          "genie-guard.leaves"
          "sini.cortex"
        ] == [
          false
          false
          false
        ];
    }
    {
      name = "checkFinal accepts the derived observe_public_overrides rendering";
      ok =
        fleet.checkFinal {
          value = publicOverridesFleet;
          self = "matrix-xmsg.bitstream";
          file = fleet.peersRenderedFor {
            fleet = publicOverridesFleet;
            self = "matrix-xmsg.bitstream";
          };
        } == [ ];
    }
  ];

  publicFleet = serviceAndLeafObserveFleet // {
    grants = serviceAndLeafObserveFleet.grants // {
      "genie-guard.leaves" = serviceAndLeafObserveFleet.grants."genie-guard.leaves" // {
        "sini.collector" = {
          allow = [ "observe" ];
          observePublic = true;
        };
      };
      "matrix-xmsg.bitstream"."sini.collector" = {
        allow = [ "observe" ];
        observePublic = true;
      };
    };
  };
  publicLeafOnlyFleet = serviceAndLeafObserveFleet // {
    grants = serviceAndLeafObserveFleet.grants // {
      "genie-guard.leaves" = serviceAndLeafObserveFleet.grants."genie-guard.leaves" // {
        "sini.collector" = {
          allow = [ "observe" ];
          observePublic = true;
        };
      };
    };
  };
  publicChecks = [
    {
      name = "observePublic grant passes fleet.check";
      ok = fleet.check publicFleet == [ ] && fleet.check publicLeafOnlyFleet == [ ];
    }
    {
      name = "observePublic renders observe_public on direct, leaf and hub entries";
      ok =
        map (self: (collectorEntry publicFleet self).observe_public or null) [
          "matrix-xmsg.bitstream"
          "genie-guard.leaves"
          "sini.cortex"
        ] == [
          true
          true
          true
        ];
    }
    {
      name = "observePublic on a relayed leaf reaches the hub without a direct grant";
      ok =
        map (self: (collectorEntry publicLeafOnlyFleet self).observe_public or null) [
          "matrix-xmsg.bitstream"
          "genie-guard.leaves"
          "sini.cortex"
        ] == [
          null
          true
          true
        ];
    }
    {
      name = "observe_public is absent without observePublic";
      ok =
        map (self: (collectorEntry serviceAndLeafObserveFleet self) ? observe_public) [
          "matrix-xmsg.bitstream"
          "genie-guard.leaves"
          "sini.cortex"
        ] == [
          false
          false
          false
        ];
    }
    {
      name = "checkFinal accepts the derived observe_public rendering";
      ok =
        fleet.checkFinal {
          value = publicFleet;
          self = "matrix-xmsg.bitstream";
          file = fleet.peersRenderedFor {
            fleet = publicFleet;
            self = "matrix-xmsg.bitstream";
          };
        } == [ ];
    }
  ];

  allChecks =
    libChecks
    ++ goldenChecks
    ++ faults
    ++ routeChecks
    ++ noBypassChecks
    ++ u2Checks
    ++ serviceAndLeafObserveChecks
    ++ observeHubLeafChecks
    ++ transcriptChecks
    ++ publicOverridesChecks
    ++ publicChecks
    ++ relayDerivedChecks;
  failures = lib.filter (c: !c.ok) allChecks;
in
if failures == [ ] then
  pkgs.runCommand "check-fleet"
    {
      nativeBuildInputs = [
        pkgs.nix
        pkgs.python3
      ];
    }
    ''
      export NIX_STATE_DIR="$TMPDIR/nix-state"
      export NIX_LOG_DIR="$TMPDIR/nix-log"
      export HOME="$TMPDIR/home"
      mkdir -p "$NIX_STATE_DIR" "$NIX_LOG_DIR" "$HOME"

      python3 - <<'PY'
      import json, re, subprocess, tempfile
      from pathlib import Path

      mdx = Path("${../../../docs/src/content/docs/case-studies/team-hub.mdx}").read_text()
      def extract(fence):
          m = re.search(rf"```{re.escape(fence)}\n(.*?)\n```", mdx, re.S)
          assert m, f"missing fenced block: {fence}"
          return m.group(1)

      fleet_nix = extract('nix title="fleet.nix"')
      laptop_json = json.loads(extract('json title="alice.laptop: peers.json"'))
      hub_json = json.loads(extract('json title="team.hub: peers.json"'))
      gpubox_json = json.loads(extract('json title="build.gpubox: peers.json"'))

      with tempfile.NamedTemporaryFile("w", suffix=".nix", delete=False) as tf:
          tf.write(fleet_nix)
          fleet_path = tf.name

      expr = f"""
      let
        pkgs = import ${pkgs.path} {{ system = "${pkgs.stdenv.hostPlatform.system}"; }};
        lib = pkgs.lib;
        fl = import ${../../modules}/_fleet.nix {{ inherit lib; }};
        teamFleet = import {fleet_path};
      in {{
        check = fl.check teamFleet;
        laptop = builtins.fromJSON (fl.peersJsonFor {{ fleet = teamFleet; self = "alice.laptop"; }});
        hub = builtins.fromJSON (fl.peersJsonFor {{ fleet = teamFleet; self = "team.hub"; }});
        gpubox = builtins.fromJSON (fl.peersJsonFor {{ fleet = teamFleet; self = "build.gpubox"; }});
      }}
      """
      out = subprocess.check_output(
          ["nix-instantiate", "--eval", "--strict", "--json", "--store", "dummy://", "--expr", expr],
          text=True,
      )
      res = json.loads(out)
      assert res["check"] == [], f"team-hub fleet.nix failed lib.fleet.check: {res['check']}"
      assert res["laptop"] == laptop_json, f"alice.laptop JSON drift: {res['laptop']} != {laptop_json}"
      assert res["hub"] == hub_json, f"team.hub JSON drift: {res['hub']} != {hub_json}"
      assert res["gpubox"] == gpubox_json, f"build.gpubox JSON drift: {res['gpubox']} != {gpubox_json}"

      # M22: assert the exact throw message text for federation.fleet with federation.enable = false.
      hm_expr = f"""
      let
        pkgs = import ${pkgs.path} {{ system = "${pkgs.stdenv.hostPlatform.system}"; }};
        lib = pkgs.lib;
        hmMod = import ${../../modules}/home-manager.nix {{ packages = {{ "${pkgs.stdenv.hostPlatform.system}".default = pkgs.hello; }}; }};
        res = lib.evalModules {{
          specialArgs = {{ inherit pkgs; }};
          modules = [
            ({{ lib, ... }}: {{
              options = {{
                xdg = {{ stateHome = lib.mkOption {{ default = "/tmp"; }}; configHome = lib.mkOption {{ default = "/tmp"; }}; dataHome = lib.mkOption {{ default = "/tmp"; }}; configFile = lib.mkOption {{ default = {{ }}; }}; dataFile = lib.mkOption {{ default = {{ }}; }}; }};
                home = {{ username = lib.mkOption {{ default = "t"; }}; homeDirectory = lib.mkOption {{ default = "/tmp"; }}; packages = lib.mkOption {{ default = [ ]; }}; sessionVariables = lib.mkOption {{ default = {{ }}; }}; file = lib.mkOption {{ default = {{ }}; }}; activation = lib.mkOption {{ default = {{ }}; }}; }};
                systemd.user = {{ startServices = lib.mkOption {{ default = "sd-switch"; }}; services = lib.mkOption {{ default = {{ }}; }}; }};
                launchd.agents = lib.mkOption {{ default = {{ }}; }};
                programs = {{ claude-code = lib.mkOption {{ default = {{ }}; }}; antigravity-cli = lib.mkOption {{ default = {{ }}; }}; codex = lib.mkOption {{ default = {{ }}; }}; }};
                services.hermes-agent = lib.mkOption {{ default = {{ }}; }};
                assertions = lib.mkOption {{ default = [ ]; }};
                warnings = lib.mkOption {{ default = [ ]; }};
              }};
            }})
            hmMod
            {{
              programs.xmsg = {{
                enable = true;
                server = {{
                  enable = true;
                  federation = {{
                    enable = false;
                    fleet = {{ value = import {fleet_path}; self = "team.hub"; }};
                  }};
                }};
              }};
            }}
          ];
        }};
      in builtins.deepSeq res.config.assertions "ok"
      """
      nx_expr = f"""
      let
        pkgs = import ${pkgs.path} {{ system = "${pkgs.stdenv.hostPlatform.system}"; }};
        lib = pkgs.lib;
        nxMod = import ${../../modules}/nixos.nix {{ packages = {{ "${pkgs.stdenv.hostPlatform.system}".default = pkgs.hello; }}; }};
        res = lib.evalModules {{
          specialArgs = {{ inherit pkgs; }};
          modules = [
            ({{ lib, ... }}: {{
              options = {{
                assertions = lib.mkOption {{ default = [ ]; }};
                warnings = lib.mkOption {{ default = [ ]; }};
                systemd.services = lib.mkOption {{ default = {{ }}; }};
                networking.firewall.allowedTCPPorts = lib.mkOption {{ default = [ ]; }};
              }};
            }})
            nxMod
            {{
              services.xmsg.instances.main.federation = {{
                enable = false;
                fleet = {{ value = import {fleet_path}; self = "team.hub"; }};
              }};
            }}
          ];
        }};
      in builtins.deepSeq res.config.assertions "ok"
      """
      for label, e in [("HM", hm_expr), ("NixOS", nx_expr)]:
          p = subprocess.run(
              ["nix-instantiate", "--eval", "--strict", "--store", "dummy://", "--expr", e],
              capture_output=True, text=True,
          )
          assert p.returncode != 0, f"{label} enable=false unexpectedly succeeded"
          assert "federation.fleet needs federation.enable" in p.stderr, (
              f"{label} enable=false missing expected message in stderr: {p.stderr}"
          )
      PY

      echo "fleet-check-complete:${toString (builtins.length allChecks)}" > $out
    ''
else
  builtins.throw "fleet check failed:\n${
    lib.concatMapStringsSep "\n" (c: "  FAIL ${c.name}") failures
  }"
