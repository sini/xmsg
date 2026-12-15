# The chart's collector mode renders the Mission Control collector pod and keeps its invariants
# (ci/tests/check-chart-collector.py): one replica the schema cannot raise, a retained PVC, a
# `prepare` step whose state dir is exactly 0700 and whose copied secrets are 0600 (run for
# real against a setgid volume), probes on GET /healthz and /readyz, no service-account token on the pod, a
# memory `/run` (XDG_RUNTIME_DIR) for the embedded leaf, a `checksum/config` pod annotation that
# changes with the Secret names and `collector.configChecksum`, and a
# restart CronJob whose Role names only this StatefulSet.
{
  perSystem =
    { pkgs, ... }:
    {
      checks.chart-collector =
        pkgs.runCommand "xmsg-chart-collector"
          {
            nativeBuildInputs = [
              pkgs.kubernetes-helm
              (pkgs.python3.withPackages (p: [ p.pyyaml ]))
            ];
          }
          ''
            export HOME="$TMPDIR"
            python3 ${./check-chart-collector.py} ${../../charts/xmsg}
            touch $out
          '';
    };
}
