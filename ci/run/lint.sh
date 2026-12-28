#!/usr/bin/env bash
set -euo pipefail
actionlint
"${PROTOC:?devShell must set PROTOC}" --version
python3 scripts/check-devshell-tools.py --self-test
python3 ci/checks/check-coverage-tests.py
python3 ci/checks/check-accepted-commit-tests.py
shellcheck -x ci/run/*.sh
"${XMSG_CI_LINT_PYTHON:?devShell must set the scheduler lint interpreter}" ci/run/test-ci.py
