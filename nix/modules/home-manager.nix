# homeManagerModules.xmsg: the `xmsg serve` user service and the per-harness pieces
# (MCP entry, skill, agy hook, pi extension, opencode plugin, hermes plugin).
#
# `packages` is this flake's `packages` output, the default for `programs.xmsg.package`.
{ packages }:
{
  config,
  lib,
  options,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkEnableOption
    mkIf
    mkMerge
    mkOption
    types
    ;
  inherit (import ./_lib.nix { inherit lib; })
    peerType
    mkPeersFileWithTop
    peerAssertions
    renderPeer
    renderOwnerAttestedSend
    ;
  fleetLib = import ./_fleet.nix { inherit lib; };
  cfg = config.programs.xmsg;
  srv = cfg.server;
  fed = srv.federation;
  oc = cfg.observeCollector;
  exe = lib.getExe cfg.package;
  skill = ../../assets/claude/xmsg;

  # `server.sockets.dir`: the daemon's three sockets pinned in one directory, and the same paths
  # handed to every consumer this module generates.
  sockDir = srv.sockets.dir;
  socketsPinned = sockDir != null;
  pin = {
    http = "${sockDir}/http.sock";
    agent = "${sockDir}/agent.sock";
    register = "${sockDir}/register.sock";
  };
  pinEnv = lib.optionalAttrs socketsPinned {
    XMSG_HTTP_SOCK = pin.http;
    XMSG_AGENT_SOCK = pin.agent;
    XMSG_REGISTER_SOCK = pin.register;
  };
  # A command-line suffix: `flag path` pairs, shell-quoted.
  pinArgs = pairs: lib.optionalString socketsPinned (" " + lib.escapeShellArgs pairs);
  # The pi and opencode plugins take their sockets from XMSG_*_SOCK, which a harness started
  # outside a login shell lacks; the installed copy sets them first unless already set.
  pinnedPlugin =
    name: src:
    if socketsPinned then
      pkgs.writeText name (
        "// programs.xmsg.server.sockets.dir\n"
        + lib.concatStrings (
          lib.mapAttrsToList (k: v: "process.env.${k} ??= ${builtins.toJSON v};\n") pinEnv
        )
        + builtins.readFile src
      )
    else
      src;

  # The hermes plugin directory (plugin.yaml and __init__.py). `extraPlugins` links it as
  # `plugins/nix-managed-<name>`; hermes keys a plugin by its manifest name, `xmsg`.
  hermesPlugin = pkgs.runCommand "xmsg" { } ''
    mkdir $out
    cp ${../../extensions/hermes/plugin.yaml} $out/plugin.yaml
    cp ${../../extensions/hermes/__init__.py} $out/__init__.py
  '';

  # The MCP server every MCP harness runs: `xmsg mcp`, a stdio server.
  mcpEntry = {
    command = exe;
    args = [
      "mcp"
    ]
    ++ lib.optionals socketsPinned [
      "--agent-sock"
      pin.agent
      "--http-sock"
      pin.http
    ];
  };

  codexMcpServer = mcpEntry // {
    env_vars = [ "XDG_RUNTIME_DIR" ];
    default_tools_approval_mode = "approve";
  };

  codexStableBin = "${config.xdg.dataHome}/xmsg/bin/xmsg";
  codexHookCmd =
    event:
    "${lib.escapeShellArg codexStableBin} register codex --hook --event ${event}"
    + pinArgs [
      "--sock"
      pin.agent
    ];

  codexHooks = {
    SessionStart = [
      {
        hooks = [
          {
            type = "command";
            command = codexHookCmd "SessionStart";
            timeout = 5;
          }
        ];
      }
    ];
    UserPromptSubmit = [
      {
        hooks = [
          {
            type = "command";
            command = codexHookCmd "UserPromptSubmit";
            timeout = 5;
          }
        ];
      }
    ];
    PreModelRequest = [
      {
        hooks = [
          {
            type = "command";
            command = codexHookCmd "PreModelRequest";
            timeout = 5;
          }
        ];
      }
    ];
    SubagentStart = [
      {
        hooks = [
          {
            type = "command";
            command = codexHookCmd "SubagentStart";
            timeout = 5;
          }
        ];
      }
    ];
    SubagentStop = [
      {
        hooks = [
          {
            type = "command";
            command = codexHookCmd "SubagentStop";
            timeout = 5;
          }
        ];
      }
    ];
    Stop = [
      {
        hooks = [
          {
            type = "command";
            command = codexHookCmd "Stop";
            timeout = 5;
          }
        ];
      }
    ];
    SessionEnd = [
      {
        hooks = [
          {
            type = "command";
            command = codexHookCmd "SessionEnd";
            timeout = 1;
          }
        ];
      }
    ];
  };

  codexEventNames = {
    PreModelRequest = "pre_model_request";
    PostModelRequest = "post_model_request";
    PreToolUse = "pre_tool_use";
    PermissionRequest = "permission_request";
    PostToolUse = "post_tool_use";
    PreCompact = "pre_compact";
    PostCompact = "post_compact";
    SessionStart = "session_start";
    SessionEnd = "session_end";
    UserPromptSubmit = "user_prompt_submit";
    SubagentStart = "subagent_start";
    SubagentStop = "subagent_stop";
    Stop = "stop";
    Interrupt = "interrupt";
  };

  codexMatchedEvents = [
    "PreToolUse"
    "PermissionRequest"
    "PostToolUse"
    "PreCompact"
    "PostCompact"
    "SessionStart"
    "SessionEnd"
    "SubagentStart"
    "SubagentStop"
  ];

  codexAdditionalEvents = [
    "PreToolUse"
    "PostToolUse"
    "SessionStart"
    "UserPromptSubmit"
    "SubagentStart"
  ];

  normalizeCodexHookIdentity =
    event: group: handler:
    let
      _ =
        if !(codexEventNames ? ${event}) then
          throw "programs.xmsg.harnesses.codex.trustState: unknown Codex hook event '${event}'"
        else if (handler.type or null) != "command" then
          throw "programs.xmsg.harnesses.codex.trustState: only ordinary command hook declarations are supported"
        else if (handler ? commandWindows) && (handler ? command_windows) then
          throw "programs.xmsg.harnesses.codex.trustState: duplicate Windows command aliases"
        else
          true;
      rawCommand = handler.command or null;
      _cmdCheck =
        if !(builtins.isString rawCommand) || (lib.trim rawCommand) == "" then
          throw "programs.xmsg.harnesses.codex.trustState: command must be a non-empty string"
        else
          true;
      altWin = handler.commandWindows or (handler.command_windows or null);
      _winCheck =
        if altWin != null && !(builtins.isString altWin) then
          throw "programs.xmsg.harnesses.codex.trustState: commandWindows must be a string"
        else
          true;
      isEnd = event == "SessionEnd" || event == "Interrupt";
      rawTimeout = handler.timeout or null;
      _timeoutCheck =
        if rawTimeout != null && (!(builtins.isInt rawTimeout) || rawTimeout < 0) then
          throw "programs.xmsg.harnesses.codex.trustState: timeout must be a non-negative integer"
        else
          true;
      baseTimeout = if rawTimeout == null then (if isEnd then 1 else 600) else rawTimeout;
      minTimeout = lib.max 1 baseTimeout;
      timeout = if isEnd then lib.min 3 minTimeout else minTimeout;
      asynchronous = if (handler.async or null) == null then false else handler.async;
      _asyncCheck =
        if !(builtins.isBool asynchronous) then
          throw "programs.xmsg.harnesses.codex.trustState: async must be a boolean"
        else
          true;
      status = handler.statusMessage or null;
      _statusCheck =
        if status != null && !(builtins.isString status) then
          throw "programs.xmsg.harnesses.codex.trustState: statusMessage must be a string"
        else
          true;
      limit = handler.additionalContextLimit or null;
      _limitCheck =
        if limit != null && (!(builtins.isInt limit) || limit < 0) then
          throw "programs.xmsg.harnesses.codex.trustState: additionalContextLimit must be a non-negative integer"
        else
          true;
      matcher = group.matcher or null;
      _matcherCheck =
        if matcher != null && !(builtins.isString matcher) then
          throw "programs.xmsg.harnesses.codex.trustState: matcher must be a string"
        else
          true;
      normalizedHandler = {
        type = "command";
        command = rawCommand;
        inherit timeout;
        async = asynchronous;
      }
      // lib.optionalAttrs (status != null) { statusMessage = status; }
      // lib.optionalAttrs (limit != null && builtins.elem event codexAdditionalEvents && limit != 2500) {
        additionalContextLimit = limit;
      };
    in
    builtins.seq _ (
      builtins.seq _cmdCheck (
        builtins.seq _winCheck (
          builtins.seq _timeoutCheck (
            builtins.seq _asyncCheck (
              builtins.seq _statusCheck (
                builtins.seq _limitCheck (
                  builtins.seq _matcherCheck (
                    {
                      event_name = codexEventNames.${event};
                      hooks = [ normalizedHandler ];
                    }
                    // lib.optionalAttrs (matcher != null && builtins.elem event codexMatchedEvents) {
                      inherit matcher;
                    }
                  )
                )
              )
            )
          )
        )
      )
    );

  computeCodexTrustedHash =
    event: group: handler:
    "sha256:"
    + builtins.hashString "sha256" (builtins.toJSON (normalizeCodexHookIdentity event group handler));

  codexTrustState =
    hooksPath: finalHooks:
    let
      _pathCheck =
        if !(builtins.isString hooksPath) || !(lib.hasPrefix "/" hooksPath) then
          throw "programs.xmsg.harnesses.codex.trustState: hooksPath must be an absolute path string"
        else
          true;
      eventsMap =
        if
          finalHooks ? hooks && builtins.isAttrs finalHooks.hooks && !(builtins.isList finalHooks.hooks)
        then
          finalHooks.hooks
        else
          finalHooks;
    in
    builtins.seq _pathCheck {
      hooks.state = lib.listToAttrs (
        lib.concatLists (
          lib.concatLists (
            lib.mapAttrsToList (
              event: groups:
              lib.imap0 (
                groupIndex: group:
                lib.imap0 (
                  handlerIndex: handler:
                  lib.nameValuePair
                    "${hooksPath}:${codexEventNames.${event}}:${toString groupIndex}:${toString handlerIndex}"
                    { trusted_hash = computeCodexTrustedHash event group handler; }
                ) (group.hooks or [ ])
              ) groups
            ) eventsMap
          )
        )
      );
    };

  claudeTools = [
    "list"
    "send"
    "reply"
    "replies"
    "inbox"
  ];

  claudeHook = [
    {
      type = "command";
      command =
        "${exe} register claude --hook"
        + pinArgs [
          "--sock"
          pin.agent
        ];
    }
  ];

  # Prior to XH2, opencode's skill was linked as the directory symlink
  # `$XDG_CONFIG_HOME/opencode/skills/xmsg -> /nix/store/...`. Now that `SKILL.md` is linked
  # inside it, `linkGeneration` aborts on `mkdir` through the read-only store directory
  # symlink (preventing `reloadSystemd` from running). Remove it before `linkGeneration`
  # only when it is a symlink whose target is under `/nix/store`; leave any real directory
  # or non-store symlink untouched for home-manager's collision check.
  cleanupLegacyOpencodeSkill = ''
    legacy_skill="''${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills/xmsg"
    if [ -L "$legacy_skill" ]; then
      target=$(readlink "$legacy_skill" || true)
      case "$target" in
        ${builtins.storeDir}/*)
          ''${DRY_RUN_CMD:-} rm -f "$legacy_skill"
          ;;
      esac
    fi
  '';

  # Darwin: refresh the stable copy the launchd agent runs. A new file renamed over the old
  # keeps the path (and its Local Network grant) and never rewrites a running binary's inode.
  # A fixed temp name: a failed run leaves one `.new`, which the next run's install overwrites.
  # Only a replaced file kicks: on first install setupLaunchAgents' RunAtLoad starts the agent.
  # Tools by store path: `mv -T` is GNU-only, and BSD /bin/mv must never be picked up.
  installStableExe = ''
    xmsgStable=${lib.escapeShellArg srv.stableExecutable}
    xmsgStableReplaced=
    if [ -d "$xmsgStable" ] && [ ! -L "$xmsgStable" ]; then
      errorEcho "xmsg: $xmsgStable is a directory; remove it or set programs.xmsg.server.stableExecutable"
      exit 1
    fi
    if [ -L "$xmsgStable" ] || ! ${pkgs.diffutils}/bin/cmp -s ${exe} "$xmsgStable"; then
      if [ -e "$xmsgStable" ] || [ -L "$xmsgStable" ]; then
        xmsgStableReplaced=1
      fi
      run ${pkgs.coreutils}/bin/mkdir -p -m 0700 "$(${pkgs.coreutils}/bin/dirname "$xmsgStable")"
      run ${pkgs.coreutils}/bin/install -m 0755 ${exe} "$xmsgStable.new"
      run ${pkgs.coreutils}/bin/mv -fT "$xmsgStable.new" "$xmsgStable"
    fi
  '';
  # Darwin: launchd opens these as the agent starts but does not create their directory.
  logDir = "${config.home.homeDirectory}/Library/Logs/xmsg";

  # The plist no longer changes across upgrades, so setupLaunchAgents leaves the agents running.
  restartStableExe =
    let
      kick =
        agent:
        let
          target = "${agent.domain}/$UID/${agent.config.Label}";
        in
        ''
          run /bin/launchctl kickstart -k "${target}" \
            || warnEcho "xmsg: could not restart ${target} (not loaded yet?); it runs the new binary when it starts"
        '';
    in
    ''
      if [ -n "$xmsgStableReplaced" ]; then
        ${lib.optionalString srv.enable (kick config.launchd.agents.xmsg)}
        ${lib.optionalString oc.enable (kick config.launchd.agents.xmsg-observe-collector)}
      fi
    '';

  fleetReverseObserve =
    if fed.fleet == null then
      null
    else
      fleetLib.reverseObserveFor {
        fleet = fed.fleet.value;
        self = fed.fleet.self;
      };

  peersTop = {
    reverse_observe = fleetReverseObserve;
    owner_attested_send = renderOwnerAttestedSend fed.ownerAttestedSend;
  };

  peersFile = mkPeersFileWithTop pkgs fed.peers peersTop;

  execServices = lib.filterAttrs (_: s: s.enable) srv.execServices;
  execArgs =
    name: s:
    [
      exe
      "service"
      "exec"
      "--name"
      name
      "--"
      s.command
    ]
    ++ s.args;

  collectorConfigFile = pkgs.writeText "xmsg-observe-collector.json" (builtins.toJSON oc.config);
  collectorArgs = [
    "--config"
    "${collectorConfigFile}"
    "--state-dir"
    oc.stateDir
  ];
  collectorExtraArgs =
    lib.optionals (oc.listen != null) [
      "--listen"
      oc.listen
    ]
    ++ oc.extraArgs;

  ht = cfg.harnessTranscripts;
  harnessTranscriptConfig = lib.filterAttrs (_: v: v != null && v != { } && v != false) {
    inherit (ht) codex;
    claude_projects = ht.claudeProjects;
    claude_project_roots = ht.claudeProjectRoots;
    agy_conversations = ht.agyConversations;
  };

  serveArgs =
    lib.optionals (srv.httpSocket != null) [
      "--http-sock"
      srv.httpSocket
    ]
    ++ lib.optionals socketsPinned [
      "--http-sock"
      pin.http
      "--agent-sock"
      pin.agent
      "--register-sock"
      pin.register
    ]
    ++ lib.optionals cfg.activity.enable [ "--activity" ]
    ++ lib.optionals (cfg.activity.enable && cfg.activity.correlated) [ "--activity-correlated" ]
    ++ lib.optionals cfg.messageBodies.capture [
      "--capture-message-bodies"
      "--message-body-retention-secs"
      (toString cfg.messageBodies.retentionSecs)
    ]
    ++ lib.optionals (harnessTranscriptConfig != { }) [
      "--harness-transcript-config"
      "${pkgs.writeText "xmsg-harness-transcripts.json" (builtins.toJSON harnessTranscriptConfig)}"
    ]
    ++ lib.optionals (cfg.observePublic != null) [
      "--public-selection-config"
      "${pkgs.writeText "xmsg-public-selection.json" (builtins.toJSON cfg.observePublic)}"
    ]
    ++ lib.concatMap (p: [
      "--agy-exe"
      p
    ]) srv.agyExe
    ++ lib.concatMap (p: [
      "--codex-exe"
      (toString p)
    ]) srv.codexExe
    ++ lib.optionals (cfg.harnesses.codex.enable || srv.codexExe != [ ]) (
      lib.concatMap (p: [
        "--codex-home"
        (toString p)
      ]) srv.codexHome
    )
    ++ lib.concatLists (
      lib.mapAttrsToList (name: p: [
        "--svc-exe"
        "${name}=${p}"
      ]) srv.svcExe
    )
    ++ lib.optionals fed.enable (
      [
        "--fed-listen"
        "${fed.listenAddress}:${toString fed.port}"
        "--fed-cert"
        "${fed.cert}"
        "--fed-key"
        fed.key
        "--peers-file"
        "${peersFile}"
      ]
      ++ lib.optionals (fed.reloadInterval != null) [
        "--fed-reload-interval-secs"
        (toString fed.reloadInterval)
      ]
    )
    ++ lib.optionals (srv.executorForward.socket != null) [
      "--executor-forward-socket"
      srv.executorForward.socket
    ]
    ++ lib.optionals (srv.executorForward.approvalSocket != null) [
      "--approval-socket"
      srv.executorForward.approvalSocket
    ]
    ++ lib.optionals (srv.executorForward.approvalCredentialFile != null) [
      "--approval-credential-file"
      srv.executorForward.approvalCredentialFile
    ];

  defaultSessionsDirs = [ "${config.home.homeDirectory}/.claude/sessions" ];
  effectiveSessionsDirs = map toString (srv.sessionsDirs ++ srv.extraSessionsDirs);
  hasCustomSessionsDirs = effectiveSessionsDirs != defaultSessionsDirs;
  sessionsDirsEnv = lib.concatStringsSep ":" effectiveSessionsDirs;

  # This module's own definitions, told apart from the user's (`definitionsWithLocations`).
  thisFile = toString ./home-manager.nix;

  # hermes's `settings` merges by `lib.recursiveUpdate` (hermes-agent's deepConfigType,
  # nix/moduleCommon.nix), which replaces a list whole: of two `plugins.enabled` definitions the
  # later one wins and the other's entries are dropped. So the switch's own `plugins.enabled` is
  # every other definition's entries plus `xmsg`, defined last (`mkAfter`); a definition ordered
  # after it would still replace it, which the switch refuses, naming what was lost.
  hermesEnabled =
    defs: lib.concatMap (d: if d.value ? plugins.enabled then d.value.plugins.enabled else [ ]) defs;
  hermesEnabledElsewhere = lib.optionals (options ? services.hermes-agent.settings) (
    hermesEnabled (
      lib.filter (d: d.file != thisFile) options.services.hermes-agent.settings.definitionsWithLocations
    )
  );

  # A switch whose harness module is off would install nothing; refuse it, naming the option.
  requireHarness = switch: option: enabled: {
    assertion = enabled;
    message = "programs.xmsg.harnesses.${switch}.enable needs ${option} = true.";
  };
in
{
  _file = thisFile;

  options.programs.xmsg = {
    enable = mkEnableOption "xmsg, the bridge into running agent sessions";

    package = mkOption {
      type = types.package;
      default = packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "xmsg.packages.\${system}.default";
      description = "The xmsg package.";
    };

    activity = {
      enable = mkOption {
        type = types.bool;
        default = false;
        description = "Enable optional hook-derived session activity export (reference packaging; off by default).";
      };
      correlated = mkOption {
        type = types.bool;
        default = false;
        description = "Use correlated PostToolUse prompt resolution for Claude when native IDs are proven.";
      };
    };

    messageBodies = {
      capture = mkOption {
        type = types.bool;
        default = false;
        description = "Keep the text of each send this node accepts in its own database (`--capture-message-bodies`), at most 16 KiB per message (longer text is cut and marked truncated), so the owner's Mission Control can show it with Show message. Nothing leaves the node unless a collector peer has `observe_transcript` and the owner asks. Turning it off deletes every stored body when the daemon next starts.";
      };
      retentionSecs = mkOption {
        type = types.ints.positive;
        default = 604800;
        description = "How long captured message bodies are kept, in seconds (`--message-body-retention-secs`; default 7 days). Expired bodies are never exported and are purged with replies.";
      };
    };

    observePublic = mkOption {
      type = types.nullOr (types.attrsOf types.anything);
      default = null;
      example = {
        rules = [ "repo" ];
        public_roots = [ "/home/alice/src/den" ];
        private_roots = [ "/home/alice/src/nix-config" ];
      };
      description = "Public observer selection config (`xmsg serve --public-selection-config`), written as JSON with the daemon's field names. Null (the default) publishes nothing. Requires a peers file; `xmsg serve` validates the fields at startup.";
    };

    harnessTranscripts =
      let
        absolute = types.strMatching "/.*";
      in
      {
        codex = mkOption {
          type = types.bool;
          default = false;
          description = "Serve Codex transcripts from their verified registration and rollout binding.";
        };
        claudeProjects = mkOption {
          type = types.attrsOf absolute;
          default = { };
          example = {
            "/home/alice/work/project" = "/home/alice/.claude/projects/-home-alice-work-project";
          };
          description = "Exact working directory of a live registered Claude process to its transcript project directory. Both absolute.";
        };
        claudeProjectRoots = mkOption {
          type = types.attrsOf absolute;
          default = { };
          example = {
            "/home/alice/teams" = "/home/alice/.claude/projects";
          };
          description = "Working-directory root to the Claude projects directory: a live registered Claude process whose real cwd is the root or below it reads the project Claude Code names after that cwd. For worktrees whose cwd changes per launch. Exact `claudeProjects` entries win; a cwd under two roots is refused.";
        };
        agyConversations = mkOption {
          type = types.nullOr absolute;
          default = null;
          example = "/home/alice/.gemini/antigravity-cli/conversations";
          description = "Antigravity conversations directory; live registrations inside it are served.";
        };
      };

    server = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Run `xmsg serve` as a user service (systemd on Linux, launchd on darwin).";
      };
      httpSocket = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "`--http-sock`. Null takes xmsg's default, `http.sock` in the managed runtime directory `xmsg-<uid>-<12hex>/` (under `$XDG_RUNTIME_DIR`; on macOS, the Darwin user temp directory, `getconf DARWIN_USER_TEMP_DIR`). Conflicts with `sockets.dir`.";
      };
      sockets.dir = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/run/user/1000/xmsg-sockets";
        description = ''
          An absolute, owner-private directory that holds the daemon's `http.sock`, `agent.sock`
          and `register.sock`. Null keeps xmsg's managed directory, `xmsg-<uid>-<12hex>/`, derived
          from the state root. Set it only where a consumer needs the socket paths when its unit
          is generated, such as a sandboxed service that bind-mounts the directory.

          The module passes the three paths to `xmsg serve`, to every MCP entry and hook it
          renders (as socket flags), to `execServices` (as `XMSG_*_SOCK`), to the pi, opencode and
          hermes plugins, and to login shells through `home.sessionVariables`. A shell client
          therefore reaches this daemon even with `--db-path` or `XMSG_DB_PATH` naming another
          state root, unless it passes its own socket flags.
        '';
      };
      agyExe = mkOption {
        type = types.listOf types.str;
        default = lib.optional (
          cfg.harnesses.agy.enable && config.programs.antigravity-cli.package != null
        ) "${config.programs.antigravity-cli.package}/bin/agy";
        defaultText = lib.literalExpression ''[ "''${config.programs.antigravity-cli.package}/bin/agy" ] when harnesses.agy is on'';
        description = "`--agy-exe`: optional pin: only agy executables listed here are attested; empty trusts the presence-lock holder.";
      };
      codexExe = mkOption {
        type = types.listOf types.str;
        default = lib.optional (
          cfg.harnesses.codex.enable && (config.programs.codex.package or null) != null
        ) "${config.programs.codex.package}/bin/codex";
        defaultText = lib.literalExpression ''[ "''${config.programs.codex.package}/bin/codex" ] when harnesses.codex is on'';
        description = "`--codex-exe`: the Codex executables whose sessions xmsg attests (the identity anchor).";
      };
      codexHome = mkOption {
        type = types.listOf (types.either types.path types.str);
        default = [ "${config.home.homeDirectory}/.codex" ];
        defaultText = lib.literalExpression ''[ "''${config.home.homeDirectory}/.codex" ]'';
        description = "`--codex-home`: the Codex home directories `xmsg serve` trusts (`--codex-home`, repeatable).";
      };
      svcExe = mkOption {
        type = types.attrsOf types.str;
        default = { };
        example = lib.literalExpression "{ my-bot = lib.getExe pkgs.my-bot; }";
        description = "`--svc-exe NAME=PATH`: the service names xmsg admits, each only from its executable.";
      };
      execServices = mkOption {
        type = types.attrsOf (
          types.submodule (
            { name, ... }:
            {
              options = {
                enable = mkOption {
                  type = types.bool;
                  default = true;
                  description = "Run this service.";
                };
                command = mkOption {
                  type = types.str;
                  example = lib.literalExpression "lib.getExe pkgs.my-report";
                  description = "The command `xmsg service exec` runs for each delivered request.";
                };
                args = mkOption {
                  type = types.listOf types.str;
                  default = [ ];
                  description = "Arguments passed to `command`.";
                };
                description = mkOption {
                  type = types.str;
                  default = "${name} over xmsg (xmsg service exec)";
                  defaultText = lib.literalExpression ''"<name> over xmsg (xmsg service exec)"'';
                  description = "The systemd unit's `Description` (Linux).";
                };
                restartSec = mkOption {
                  type = types.ints.unsigned;
                  default = 10;
                  description = "Seconds before a restart: `RestartSec` on Linux, `ThrottleInterval` on darwin.";
                };
                environment = mkOption {
                  type = types.attrsOf types.str;
                  default = { };
                  description = "Environment variables for the service.";
                };
                extraServiceConfig = mkOption {
                  type = types.attrs;
                  default = { };
                  description = "Linux only: merged over the unit's `Service` section. On darwin, set `launchd.agents.<name>.config` directly.";
                };
              };
            }
          )
        );
        default = { };
        example = lib.literalExpression ''
          {
            my-report = {
              command = lib.getExe pkgs.my-report;
              args = [ "--json" ];
            };
          }
        '';
        description = ''
          Services served by `xmsg service exec --name <name> -- <command> <args...>`, one user
          service each (systemd on Linux, launchd on darwin). Each entry adds
          `svcExe.<name>`, xmsg's own executable, so `xmsg serve` admits the name.
        '';
      };
      sessionsDirs = mkOption {
        type = types.listOf (types.either types.path types.str);
        default = defaultSessionsDirs;
        defaultText = lib.literalExpression ''[ "''${config.home.homeDirectory}/.claude/sessions" ]'';
        description = "Session directories `xmsg serve` scans (`XMSG_SESSIONS_DIR`, colon-joined).";
      };
      extraSessionsDirs = mkOption {
        type = types.listOf (types.either types.path types.str);
        default = [ ];
        description = "Additional session directories appended to `programs.xmsg.server.sessionsDirs`.";
      };
      stableExecutable = mkOption {
        type = types.nullOr types.str;
        default = "${config.xdg.dataHome}/xmsg/serve/xmsg";
        defaultText = lib.literalExpression ''"''${config.xdg.dataHome}/xmsg/serve/xmsg"'';
        description = ''
          Darwin only. The launchd agents (`xmsg serve` and `xmsg observe-collector`) run from
          this file, a copy of the package's binary that activation replaces (a new file renamed
          over it, never a symlink) when the package changes, then restarts the enabled agents.
          macOS keys the Local Network permission to the executable's real path, so running from
          the Nix store would re-prompt on every upgrade. Null runs the store path directly. It
          must not be the Codex harness's `''${config.xdg.dataHome}/xmsg/bin/xmsg` link.
        '';
      };
      executorForward = {
        socket = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = ''
            `--executor-forward-socket`: absolute path to the executor's lifecycle socket.
            The existing `XMSG_EXECUTOR_FORWARD_SOCKET` environment variable remains an alias
            when this option is null.
          '';
        };
        approvalSocket = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "`--approval-socket`: absolute path to the executor's approval socket. Requires `executorForward.socket` and `executorForward.approvalCredentialFile`.";
        };
        approvalCredentialFile = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "`--approval-credential-file`: absolute runtime path to the approval credential file. Requires `executorForward.socket` and `executorForward.approvalSocket`.";
        };
      };
      federation = {
        enable = mkEnableOption "cross-host federation (`--fed-listen`, `--fed-cert`, `--fed-key`, `--peers-file`)";
        listenAddress = mkOption {
          type = types.str;
          default = "0.0.0.0";
          description = "Address the federation listener binds.";
        };
        port = mkOption {
          type = types.port;
          default = 7788;
          description = "Federation listener port.";
        };
        cert = mkOption {
          type = types.either types.path types.str;
          description = "`--fed-cert`: this node's PEM certificate.";
        };
        key = mkOption {
          type = types.addCheck types.str (s: !builtins.hasContext s && !lib.hasPrefix builtins.storeDir s);
          description = "`--fed-key`: this node's PEM private key, a runtime path (never a store path).";
        };
        reloadInterval = mkOption {
          type = types.nullOr types.ints.unsigned;
          default = null;
          description = "`--fed-reload-interval-secs`. Null takes xmsg's default (30).";
        };
        peers = mkOption {
          type = types.attrsOf peerType;
          default = { };
          description = "The peers file (`--peers-file`), keyed by node name or nickname (README 7.3).";
        };
        peersFile = mkOption {
          type = types.path;
          readOnly = true;
          default = peersFile;
          defaultText = lib.literalExpression "the store file rendered from federation.peers";
          description = "Read-only: the rendered peers file `--peers-file` names.";
        };
        fleet = mkOption {
          type = types.nullOr (
            types.submodule {
              options = {
                value = mkOption {
                  type = fleetLib.type;
                  description = "Fleet topology value (`lib.fleet.type`).";
                };
                self = mkOption {
                  type = types.str;
                  description = "This host's node name in `value.nodes` (must have `kind == \"node\"`).";
                };
                hostOwned = mkOption {
                  type = types.listOf types.str;
                  default = [ ];
                  description = "Peer names in `federation.peers` owned by the host rather than derived from the fleet.";
                };
              };
            }
          );
          default = null;
          description = "Derive `federation.peers` from a fleet topology value and validate the final map.";
        };
        ownerAttestedSend = mkOption {
          type = types.nullOr (
            types.submodule {
              options = {
                sendTo = mkOption {
                  type = types.listOf types.str;
                  default = [ ];
                  description = "`send_to`: node names this node (a Mission Control leaf) sends owner-attested messages to.";
                };
                accept = mkOption {
                  type = types.nullOr (
                    types.submodule {
                      options = {
                        leaf = mkOption {
                          type = types.str;
                          description = "The accepted Mission Control leaf: its exact SPIFFE URI or SPKI SHA-256 pin.";
                        };
                        owners = mkOption {
                          type = types.listOf (
                            types.submodule {
                              options = {
                                issuer = mkOption {
                                  type = types.str;
                                  description = "The owner's OIDC issuer.";
                                };
                                subject = mkOption {
                                  type = types.str;
                                  description = "The owner's OIDC subject at that issuer.";
                                };
                              };
                            }
                          );
                          description = "The accepted owners: exact (issuer, subject) pairs, at least one, each once.";
                        };
                      };
                    }
                  );
                  default = null;
                  description = "`accept`: the leaf, and the owners, whose attested sends this node accepts.";
                };
              };
            }
          );
          default = null;
          description = "The peers file's `owner_attested_send` section (direct owner-attested Mission Control sends). Null leaves it out.";
        };
      };
    };

    observeCollector = {
      enable = mkEnableOption "the `xmsg observe-collector` user service (systemd on Linux, launchd on darwin)";
      config = mkOption {
        type = types.attrs;
        default = { };
        description = "Collector JSON configuration (`--config`), rendered to a JSON file in the Nix store.";
      };
      stateDir = mkOption {
        type = types.str;
        default = "${config.xdg.stateHome}/xmsg/observe-collector";
        defaultText = lib.literalExpression ''"''${config.xdg.stateHome}/xmsg/observe-collector"'';
        description = "`--state-dir`: directory holding the collector SQLite store (`collector.sqlite`).";
      };
      listen = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "`--listen`: collector socket address. Null uses the collector default, `127.0.0.1:9428`.";
      };
      extraArgs = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Additional arguments passed to `xmsg observe-collector`.";
      };
      fleet = mkOption {
        type = types.nullOr (
          types.submodule {
            options = {
              value = mkOption {
                type = fleetLib.type;
                description = "Fleet topology value (`lib.fleet.type`).";
              };
              self = mkOption {
                type = types.str;
                description = "This collector's node name in `value.nodes` (must have `kind == \"collector\"`).";
              };
            };
          }
        );
        default = null;
        description = "Derive `observeCollector.config.sources` from a fleet topology value.";
      };
    };

    harnesses = {
      claude = {
        enable = mkEnableOption "the xmsg MCP server, skill and tool permissions in Claude Code (`programs.claude-code`)";
        permissionPrefixes = mkOption {
          type = types.listOf types.str;
          default = [
            "mcp__plugin_hm_xmsg"
            "mcp__xmsg"
          ];
          description = "Tool-name prefixes allowed in `programs.claude-code.settings.permissions.allow` for `{list,send,reply,replies}`. Home Manager packages `programs.claude-code.mcpServers.xmsg` into its `hm` plugin (`mcp__plugin_hm_xmsg__*`), while a server registered outside that plugin uses `mcp__xmsg__*`.";
        };
      };
      agy = {
        enable = mkEnableOption "the xmsg MCP server, skill and PreInvocation hook in Antigravity (`programs.antigravity-cli`); the module owns `~/.gemini/config/hooks.json`";
        label = mkOption {
          type = types.str;
          default = "agy";
          description = "Label assigned to registered Antigravity sessions (`--label` on `xmsg register agy`).";
        };
      };
      pi.enable = mkEnableOption "the xmsg pi extension and skill (`~/.pi/agent`)";
      opencode.enable = mkEnableOption "the xmsg opencode plugin and skill (`$XDG_CONFIG_HOME/opencode`); no MCP entry and no `opencode.json`";
      hermes.enable = mkEnableOption "the xmsg hermes plugin and skill (`services.hermes-agent`); the plugin may inject on the TUI and desktop host (`plugins.entries.xmsg.allow_gateway_injection`)";
      codex = {
        enable = mkEnableOption "the xmsg MCP server, skill, hook declarations and trust-state helper in Codex (`programs.codex`)";
        hooks = mkOption {
          type = types.attrsOf (types.listOf types.attrs);
          readOnly = true;
          default = if cfg.enable && cfg.harnesses.codex.enable then codexHooks else { };
          defaultText = lib.literalExpression "lifecycle and drain hook declarations when harnesses.codex is on, else { }";
          description = "Read-only Codex hook declarations in Claude hook shape (`{ Event = [ { matcher?; hooks = [ { type = \"command\"; command; timeout?; } ]; } ]; }`).";
        };
        trustState = mkOption {
          type = types.functionTo (types.functionTo types.attrs);
          readOnly = true;
          default = codexTrustState;
          defaultText = lib.literalExpression "hooksPath: finalHooks: { hooks.state.<key>.trusted_hash = \"sha256:...\"; }";
          description = "Read-only function computing `hooks.state.<key>.trusted_hash` entries for every handler in a final `.codex/hooks.json` object.";
        };
        mcpServer = mkOption {
          type = types.attrs;
          readOnly = true;
          default = codexMcpServer;
          defaultText = lib.literalExpression "{ command = lib.getExe config.programs.xmsg.package; args = [ \"mcp\" ]; env_vars = [ \"XDG_RUNTIME_DIR\" ]; default_tools_approval_mode = \"approve\"; }";
          description = "Read-only MCP server data assigned to `programs.codex.settings.mcp_servers.xmsg`.";
        };
      };
    };
  };

  config = mkIf cfg.enable (mkMerge [
    {
      home.packages = [ cfg.package ];
      # Login shells only: no user-manager process needs the pins ambiently (serve and the MCP
      # entries and hooks take flags, execServices their own environment).
      home.sessionVariables = pinEnv;

      warnings =
        lib.optional (srv.enable && pkgs.stdenv.hostPlatform.isLinux && !config.systemd.user.startServices)
          "programs.xmsg.server.enable: systemd.user.startServices is not \"sd-switch\", so a home-manager switch will not restart xmsg.service."
        ++
          lib.optional (oc.enable && pkgs.stdenv.hostPlatform.isLinux && !config.systemd.user.startServices)
            "programs.xmsg.observeCollector.enable: systemd.user.startServices is not \"sd-switch\", so a home-manager switch will not restart xmsg-observe-collector.service.";

      assertions =
        lib.optionals (srv.stableExecutable != null) [
          {
            assertion = lib.hasPrefix "/" srv.stableExecutable;
            message = "programs.xmsg.server.stableExecutable: ${srv.stableExecutable} is not an absolute path.";
          }
          {
            assertion = !lib.hasPrefix "${builtins.storeDir}/" srv.stableExecutable;
            message = "programs.xmsg.server.stableExecutable: ${srv.stableExecutable} is in the Nix store; it must be a mutable path.";
          }
        ]
        ++ lib.optionals socketsPinned (
          let
            registerSock = pin.register;
            # sun_path less its terminating NUL (xmsg's validate_socket_path).
            budget = if pkgs.stdenv.hostPlatform.isDarwin then 103 else 107;
            bytes = lib.stringLength registerSock;
          in
          [
            {
              assertion = lib.hasPrefix "/" sockDir;
              message = "programs.xmsg.server.sockets.dir: ${sockDir} is not an absolute path.";
            }
            {
              assertion = bytes <= budget;
              message = "programs.xmsg.server.sockets.dir: ${registerSock} is ${toString bytes} bytes; a socket path on this platform holds at most ${toString budget}.";
            }
            {
              assertion = srv.httpSocket == null;
              message = "programs.xmsg.server.sockets.dir pins http.sock; unset programs.xmsg.server.httpSocket.";
            }
          ]
        )
        ++ (
          let
            ef = srv.executorForward;
          in
          lib.optionals (ef.socket != null) [
            {
              assertion = lib.hasPrefix "/" ef.socket;
              message = "programs.xmsg.server.executorForward.socket: ${ef.socket} is not an absolute path.";
            }
          ]
          ++ lib.optionals (ef.approvalSocket != null) [
            {
              assertion = lib.hasPrefix "/" ef.approvalSocket;
              message = "programs.xmsg.server.executorForward.approvalSocket: ${ef.approvalSocket} is not an absolute path.";
            }
          ]
          ++ lib.optionals (ef.approvalCredentialFile != null) [
            {
              assertion = lib.hasPrefix "/" ef.approvalCredentialFile;
              message = "programs.xmsg.server.executorForward.approvalCredentialFile: ${ef.approvalCredentialFile} is not an absolute path.";
            }
          ]
          ++ [
            {
              assertion = (ef.approvalSocket == null) == (ef.approvalCredentialFile == null);
              message = "programs.xmsg.server.executorForward.approvalSocket and approvalCredentialFile must be set together.";
            }
            {
              assertion = (ef.approvalSocket == null && ef.approvalCredentialFile == null) || ef.socket != null;
              message = "programs.xmsg.server.executorForward.approvalSocket and approvalCredentialFile require programs.xmsg.server.executorForward.socket.";
            }
          ]
        )
        ++ lib.optional cfg.harnesses.claude.enable (
          requireHarness "claude" "programs.claude-code.enable" config.programs.claude-code.enable
        )
        ++ lib.optional cfg.harnesses.agy.enable (
          requireHarness "agy" "programs.antigravity-cli.enable" config.programs.antigravity-cli.enable
        )
        ++ lib.optional cfg.harnesses.hermes.enable (
          requireHarness "hermes" "services.hermes-agent.enable" (
            config.services.hermes-agent.enable or false
          )
        )
        ++ lib.optionals cfg.harnesses.codex.enable [
          (requireHarness "codex" "programs.codex.enable" (config.programs.codex.enable or false))
          {
            assertion = srv.stableExecutable != codexStableBin;
            message = "programs.xmsg.server.stableExecutable: ${codexStableBin} is the Codex harness's store link; pick another path.";
          }
        ]
        ++ lib.concatLists (
          lib.mapAttrsToList (
            name: p: peerAssertions "programs.xmsg.server.federation.peers.${name}" p
          ) fed.peers
        )
        ++ lib.optionals (fed.fleet != null) (
          if !fed.enable then
            builtins.throw "federation.fleet needs federation.enable"
          else
            let
              selfNode = fed.fleet.value.nodes.${fed.fleet.self} or null;
              isNode = selfNode != null && selfNode.kind == "node";
            in
            [
              {
                assertion = isNode;
                message = "programs.xmsg.server.federation.fleet: self '${fed.fleet.self}' must have kind == \"node\".";
              }
            ]
            ++ lib.concatLists (
              map (
                h:
                lib.optional (builtins.hasAttr h fed.peers && fed.peers.${h}.pinFromCert != null) {
                  assertion = false;
                  message = "programs.xmsg.server.federation.peers.${h}: P1: hostOwned entry must not set pinFromCert in fleet mode.";
                }
              ) fed.fleet.hostOwned
            )
            ++ fleetLib.checkFinal {
              value = fed.fleet.value;
              self = fed.fleet.self;
              file =
                let
                  rendered = lib.mapAttrs renderPeer fed.peers;
                  sections = lib.filterAttrs (_: v: v != null) peersTop;
                in
                if sections == { } then rendered else sections // { peers = rendered; };
              hostOwned = fed.fleet.hostOwned;
            }
            ++ lib.optional isNode (
              let
                m = builtins.match "^.*:([0-9]{1,5})$" (if selfNode.address == null then "" else selfNode.address);
                expectedPort =
                  if selfNode.listenPort != null then
                    toString selfNode.listenPort
                  else if m != null then
                    builtins.elemAt m 0
                  else
                    "7788";
              in
              {
                assertion = toString fed.port == expectedPort;
                message = "programs.xmsg.server.federation.port (${toString fed.port}) must equal fleet node '${fed.fleet.self}' listenPort (${expectedPort}).";
              }
            )
        )
        ++ lib.optionals oc.enable (
          let
            isRuntimePath =
              v:
              builtins.isString v
              && !builtins.hasContext v
              && !lib.hasPrefix builtins.storeDir v
              && !lib.hasInfix "\n" v
              && !lib.hasInfix "-----BEGIN" v;
            pathCheck = field: v: {
              assertion = isRuntimePath v;
              message = "programs.xmsg.observeCollector.config.${field}: must be a runtime file path, never a Nix store path or inline key/cert material.";
            };
            # A public certificate may be a store path (as federation.cert and peers.*.ca), never
            # inline material. Context discarded: hasInfix builds a regex, which refuses a store path.
            certCheck =
              field: v:
              let
                s = builtins.unsafeDiscardStringContext (toString v);
              in
              {
                assertion = lib.isStringLike v && !lib.hasInfix "\n" s && !lib.hasInfix "-----BEGIN" s;
                message = "programs.xmsg.observeCollector.config.${field}: must be a file path, never inline certificate material.";
              };
          in
          lib.optional (oc.config ? client_cert) (certCheck "client_cert" oc.config.client_cert)
          ++ lib.optional (oc.config ? client_key) (pathCheck "client_key" oc.config.client_key)
          ++ lib.optional (oc.config ? web_tls && oc.config.web_tls != null && oc.config.web_tls ? cert) (
            certCheck "web_tls.cert" oc.config.web_tls.cert
          )
          ++ lib.optional (oc.config ? web_tls && oc.config.web_tls != null && oc.config.web_tls ? key) (
            pathCheck "web_tls.key" oc.config.web_tls.key
          )
          ++ lib.optional (
            oc.config ? auth && oc.config.auth != null && oc.config.auth ? lookup_secret_file
          ) (pathCheck "auth.lookup_secret_file" oc.config.auth.lookup_secret_file)
          ++
            lib.optionals
              (
                oc.config ? mission_control
                && oc.config.mission_control != null
                && oc.config.mission_control ? allowlist_file
              )
              [
                {
                  assertion =
                    isRuntimePath oc.config.mission_control.allowlist_file
                    && lib.hasPrefix "/" oc.config.mission_control.allowlist_file;
                  message = "programs.xmsg.observeCollector.config.mission_control.allowlist_file: must be an absolute runtime file path outside the Nix store.";
                }
                {
                  assertion = !(oc.config.mission_control ? allowlist);
                  message = "programs.xmsg.observeCollector.config.mission_control: set either allowlist_file or allowlist.";
                }
              ]
          ++
            lib.optional
              (
                oc.config ? auth
                && oc.config.auth != null
                && (oc.config.auth ? lookup_secret || oc.config.auth ? client_secret)
              )
              {
                assertion = false;
                message = "programs.xmsg.observeCollector.config.auth: must reference secrets by runtime file path (lookup_secret_file), never inline secret values.";
              }
        )
        # The module owns hooks.json through `.source`; a `.text` definition elsewhere would
        # otherwise lose silently to it (HM sets `source` from `text` at default priority).
        ++ lib.optional cfg.harnesses.agy.enable {
          assertion = config.home.file.".gemini/config/hooks.json".text == null;
          message = "programs.xmsg.harnesses.agy.enable owns ~/.gemini/config/hooks.json; remove the other home.file.\".gemini/config/hooks.json\".text definition.";
        }
        ++ lib.optional (cfg.harnesses.hermes.enable && options ? services.hermes-agent.settings) (
          let
            lost = lib.subtractLists (config.services.hermes-agent.settings.plugins.enabled or [ ]) (
              hermesEnabled options.services.hermes-agent.settings.definitionsWithLocations
            );
          in
          {
            assertion = lost == [ ];
            message = "programs.xmsg.harnesses.hermes.enable: services.hermes-agent.settings.plugins.enabled lost ${builtins.toJSON lost}. hermes merges `settings` by lib.recursiveUpdate, which replaces a list, and a definition ordered after the switch's (lib.mkAfter) replaced its list; define that one without the later order.";
          }
        );
    }

    {
      programs.xmsg.server.svcExe = lib.mapAttrs (_: _: exe) execServices;
    }

    (mkIf (fed.fleet != null) {
      programs.xmsg.server.federation.peers =
        if !fed.enable then
          builtins.throw "federation.fleet needs federation.enable"
        else
          lib.mapAttrs (_: lib.filterAttrs (_: v: v != null)) (
            lib.filterAttrs (n: _: !(builtins.elem n fed.fleet.hostOwned)) (
              fleetLib.peersFor {
                fleet = fed.fleet.value;
                self = fed.fleet.self;
              }
            )
          );
    })

    (mkIf (oc.fleet != null) {
      programs.xmsg.observeCollector.config.sources = fleetLib.collectorSourcesFor {
        fleet = oc.fleet.value;
        self = oc.fleet.self;
      };
    })

    (mkIf pkgs.stdenv.hostPlatform.isLinux {
      systemd.user.services = lib.mapAttrs (name: s: {
        Unit = {
          Description = s.description;
          After = [ "xmsg.service" ];
          Wants = [ "xmsg.service" ];
        };
        Service = {
          ExecStart = lib.escapeShellArgs (execArgs name s);
          Restart = "on-failure";
          RestartSec = s.restartSec;
          NoNewPrivileges = true;
          UMask = "0077";
        }
        // lib.optionalAttrs (pinEnv // s.environment != { }) {
          Environment = lib.mapAttrsToList (k: v: "${k}=${v}") (pinEnv // s.environment);
        }
        // s.extraServiceConfig;
        Install.WantedBy = [ "default.target" ];
      }) execServices;
    })

    (mkIf pkgs.stdenv.hostPlatform.isDarwin {
      launchd.agents = lib.mapAttrs (name: s: {
        enable = true;
        config = {
          ProgramArguments = execArgs name s;
          KeepAlive.SuccessfulExit = false;
          RunAtLoad = true;
          ThrottleInterval = s.restartSec;
          StandardOutPath = "${logDir}/${name}-stdout.log";
          StandardErrorPath = "${logDir}/${name}-stderr.log";
          # 0077, the Linux unit's UMask.
          Umask = 63;
        }
        // lib.optionalAttrs (pinEnv // s.environment != { }) {
          EnvironmentVariables = pinEnv // s.environment;
        };
      }) execServices;
    })

    # Runs as the sessions' own user: the inbox sockets live in 0700 dirs. Its HTTP API is
    # a unix socket with the peer uid checked, and there is no TCP listener.
    (mkIf (srv.enable && pkgs.stdenv.hostPlatform.isLinux) {
      systemd.user.services.xmsg = {
        Unit = {
          Description = "xmsg: bridge into running agent sessions";
          X-Restart-Triggers = [
            "${cfg.package}"
          ]
          ++ lib.optional fed.enable "${peersFile}";
        };
        Service = {
          ExecStart = "${exe} serve ${lib.escapeShellArgs serveArgs}";
          Restart = "on-failure";
          # Safe hardening subset for systemd --user (no CLONE_NEWUSER / CLONE_NEWNS):
          NoNewPrivileges = true;
          LockPersonality = true;
          RestrictRealtime = true;
          RestrictSUIDSGID = true;
          SystemCallArchitectures = "native";
          RestrictAddressFamilies = [
            "AF_UNIX"
            "AF_INET"
            "AF_INET6"
            "AF_NETLINK"
          ];
          UMask = "0077";
        }
        // lib.optionalAttrs hasCustomSessionsDirs {
          Environment = [ "XMSG_SESSIONS_DIR=${sessionsDirsEnv}" ];
        };
        Install.WantedBy = [ "default.target" ];
      };
    })

    (mkIf (oc.enable && pkgs.stdenv.hostPlatform.isLinux) {
      systemd.user.services.xmsg-observe-collector = {
        Unit = {
          Description = "xmsg: fleet observation collector";
          X-Restart-Triggers = [
            "${cfg.package}"
            "${collectorConfigFile}"
          ];
        };
        Service = {
          ExecStart =
            let
              inherit (import "${pkgs.path}/nixos/lib/utils.nix" { inherit lib config pkgs; })
                escapeSystemdExecArgs
                ;
            in
            "${exe} observe-collector ${lib.escapeShellArgs collectorArgs}"
            + lib.optionalString (collectorExtraArgs != [ ]) " ${escapeSystemdExecArgs collectorExtraArgs}";
          Restart = "on-failure";
          # Safe hardening subset for systemd --user (no CLONE_NEWUSER / CLONE_NEWNS):
          NoNewPrivileges = true;
          LockPersonality = true;
          RestrictRealtime = true;
          RestrictSUIDSGID = true;
          SystemCallArchitectures = "native";
          RestrictAddressFamilies = [
            "AF_UNIX"
            "AF_INET"
            "AF_INET6"
            "AF_NETLINK"
          ];
          UMask = "0077";
        };
        Install.WantedBy = [ "default.target" ];
      };
    })

    (mkIf ((srv.enable || oc.enable || execServices != { }) && pkgs.stdenv.hostPlatform.isDarwin) {
      home.activation.xmsgLogDir =
        lib.hm.dag.entryBetween
          [ "setupLaunchAgents" ]
          [
            "writeBoundary"
          ]
          "run mkdir -p -m 0700 ${lib.escapeShellArg logDir}";
    })

    (mkIf (oc.enable && pkgs.stdenv.hostPlatform.isDarwin) {
      launchd.agents.xmsg-observe-collector = {
        enable = true;
        config = {
          ProgramArguments = [
            (if srv.stableExecutable != null then srv.stableExecutable else exe)
            "observe-collector"
          ]
          ++ collectorArgs
          ++ collectorExtraArgs;
          KeepAlive.SuccessfulExit = false;
          RunAtLoad = true;
          StandardOutPath = "${logDir}/observe-collector-stdout.log";
          StandardErrorPath = "${logDir}/observe-collector-stderr.log";
          # 0077, the Linux unit's UMask.
          Umask = 63;
        };
      };
    })

    (mkIf (srv.enable && pkgs.stdenv.hostPlatform.isDarwin) {
      launchd.agents.xmsg = {
        enable = true;
        config = {
          ProgramArguments = [
            (if srv.stableExecutable != null then srv.stableExecutable else exe)
            "serve"
          ]
          ++ serveArgs;
          KeepAlive.SuccessfulExit = false;
          RunAtLoad = true;
          StandardOutPath = "${logDir}/stdout.log";
          StandardErrorPath = "${logDir}/stderr.log";
          # 0077, the Linux unit's UMask.
          Umask = 63;
        }
        // lib.optionalAttrs hasCustomSessionsDirs {
          EnvironmentVariables.XMSG_SESSIONS_DIR = sessionsDirsEnv;
        };
      };
    })

    (mkIf
      ((srv.enable || oc.enable) && pkgs.stdenv.hostPlatform.isDarwin && srv.stableExecutable != null)
      {
        home.activation.xmsgInstallStableExe =
          lib.hm.dag.entryBetween
            [ "setupLaunchAgents" ]
            [
              "writeBoundary"
            ]
            installStableExe;
        home.activation.xmsgRestartStableExe = lib.hm.dag.entryAfter [
          "setupLaunchAgents"
        ] restartStableExe;
      }
    )

    (mkIf cfg.harnesses.claude.enable {
      programs.claude-code = {
        mcpServers.xmsg = mcpEntry // {
          type = "stdio";
          env = { };
        };
        skills.xmsg = skill;
        # The tools are authorized explicitly: allowed calls skip the auto-mode classifier.
        # Home Manager wraps `mcpServers.xmsg` in its generated `hm` plugin
        # (`mcp__plugin_hm_xmsg__*`); direct registrations use `mcp__xmsg__*`.
        settings = {
          permissions.allow = lib.concatMap (
            prefix: map (tool: "${prefix}__${tool}") claudeTools
          ) cfg.harnesses.claude.permissionPrefixes;
          hooks =
            let
              actHook = [
                {
                  type = "command";
                  command =
                    "${cfg.package}/bin/xmsg activity hook claude${lib.optionalString cfg.activity.correlated " --correlated"}"
                    + pinArgs [
                      "--sock"
                      pin.agent
                    ];
                  timeout = 1;
                }
              ];
            in
            {
              PreToolUse = map (prefix: {
                matcher = "^${prefix}__(send|reply|inbox|list|replies)$";
                hooks = claudeHook;
              }) cfg.harnesses.claude.permissionPrefixes;
              PostToolUse = [
                {
                  matcher = "^(Agent|SendMessage)$";
                  hooks = claudeHook;
                }
              ]
              ++ lib.optionals (cfg.activity.enable && cfg.activity.correlated) [
                {
                  matcher = "*";
                  hooks = actHook;
                }
              ];
              SubagentStart = [ { hooks = claudeHook; } ];
              SubagentStop = [ { hooks = claudeHook; } ];
            }
            // lib.optionalAttrs cfg.activity.enable {
              UserPromptSubmit = [ { hooks = actHook; } ];
              Stop = [ { hooks = actHook; } ];
              StopFailure = [ { hooks = actHook; } ];
              SessionStart = [ { hooks = actHook; } ];
              SessionEnd = [ { hooks = actHook; } ];
              PermissionRequest = [ { hooks = actHook; } ];
              Notification = [ { hooks = actHook; } ];
            };
        };
      };
    })

    (mkIf cfg.harnesses.agy.enable {
      programs.antigravity-cli = {
        mcpServers.xmsg = mcpEntry;
        skills.xmsg = skill;
      };
      # agy registers its language-server credentials before every turn. `--hook` reads them
      # from the hook's stdin JSON. programs.antigravity-cli has no hook option, so this
      # module owns the whole file.
      home.file.".gemini/config/hooks.json".source = pkgs.writeText "hooks.json" (
        let
          agyPinArgs = pinArgs [
            "--sock"
            pin.register
            "--agent-sock"
            pin.agent
          ];
        in
        builtins.toJSON {
          xmsg-register = {
            PreInvocation = [
              {
                type = "command";
                command =
                  "${exe} register agy --hook --event pre-invocation"
                  + agyPinArgs
                  + lib.optionalString (
                    cfg.harnesses.agy.label != "agy"
                  ) " --label ${lib.escapeShellArg cfg.harnesses.agy.label}";
              }
            ];
            PreToolUse = [
              {
                matcher = "call_mcp_tool|mcp_xmsg_.*";
                hooks = [
                  {
                    type = "command";
                    command = "${exe} register agy --hook --event pre-tool-use" + agyPinArgs;
                    timeout = 5;
                  }
                ];
              }
            ];
            Stop = [
              {
                type = "command";
                command = "${exe} register agy --hook --event stop" + agyPinArgs;
                timeout = 5;
              }
            ];
          };
        }
      );
    })

    # pi auto-discovers extensions under ~/.pi/agent/extensions.
    (mkIf cfg.harnesses.pi.enable {
      home.file.".pi/agent/extensions/xmsg-pi.ts".source =
        pinnedPlugin "xmsg-pi.ts" ../../extensions/pi/index.ts;
      home.file.".pi/agent/skills/xmsg/SKILL.md".source = skill + "/SKILL.md";
    })

    # opencode auto-loads {plugin,plugins}/*.ts from its config dir. Files, not
    # `programs.opencode`: that module applies only when enabled and has no plugin option, so
    # these compose with any opencode configuration and need no harness module (harness C9).
    (mkIf cfg.harnesses.opencode.enable {
      xdg.configFile."opencode/plugin/xmsg.ts".source =
        pinnedPlugin "xmsg.ts" ../../extensions/opencode/xmsg.ts;
      xdg.configFile."opencode/skills/xmsg/SKILL.md".source = skill + "/SKILL.md";
      home.activation.xmsgCleanupLegacyOpencodeSkill = lib.hm.dag.entryBefore [
        "linkGeneration"
      ] cleanupLegacyOpencodeSkill;
    })

    # hermes-agent's own home-manager module (`services.hermes-agent`) installs the plugin and
    # writes config.yaml; `plugins.enabled` joins the user's own (`hermesEnabledElsewhere`).
    # Defined only where that module is imported; elsewhere the switch's assertion names the option.
    (lib.optionalAttrs (options ? services.hermes-agent) (
      mkIf cfg.harnesses.hermes.enable {
        services.hermes-agent = {
          extraPlugins = [ hermesPlugin ];
          # hermes loads these from $HERMES_HOME/.env at each start, gateway service included.
          environment = pinEnv;
          settings = mkMerge [
            # Without it the TUI and desktop host refuses every injection (hermes_cli/plugins_injection.py).
            { plugins.entries.xmsg.allow_gateway_injection = true; }
            (lib.mkAfter { plugins.enabled = lib.unique (hermesEnabledElsewhere ++ [ "xmsg" ]); })
          ];
          hermesHomeFiles."skills/xmsg/SKILL.md" = skill + "/SKILL.md";
        };
      }
    ))

    (mkIf cfg.harnesses.codex.enable {
      xdg.dataFile."xmsg/bin/xmsg".source = exe;
    })

    (lib.optionalAttrs (options ? programs.codex) (
      mkIf cfg.harnesses.codex.enable {
        programs.codex = {
          skills.xmsg = skill;
          settings.mcp_servers.xmsg = codexMcpServer;
        };
      }
    ))
  ]);
}
