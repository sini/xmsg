#!/usr/bin/env bash
set -euo pipefail
sha=$(git rev-parse HEAD)
case $1 in
  docs)
    export MAIN_REF=$sha
    cd docs
    export COREPACK_ENABLE_DOWNLOAD_PROMPT=0 COREPACK_ENABLE_AUTO_PIN=0
    export COREPACK_HOME="${RUNNER_TEMP:-$PWD/../target}/docs-corepack"
    export DOCS_STATUS_STRICT="${DOCS_STATUS_STRICT:-false}"
    corepack pnpm install --frozen-lockfile
    corepack pnpm run status:test
    corepack pnpm run build
    ;;
  oci)
    image=$(nix build -L --no-link --print-out-paths .#image)
    nix build -L --no-link .#checks.x86_64-linux.image
    mkdir -p .artifacts/oci
    install -m 0644 "$image" .artifacts/oci/result-image
    (cd .artifacts/oci && sha256sum result-image > image.sha256 && echo "$sha" > commit)
    ;;
  publish-oci)
    [[ $GITHUB_REPOSITORY == sini/xmsg && $GITHUB_EVENT_NAME == push && $GITHUB_REF == refs/heads/main ]]
    [[ $GITHUB_SHA == "$sha" && $(< .artifacts/oci/commit) == "$sha" ]]
    (cd .artifacts/oci && sha256sum -c image.sha256)
    export DOCKER_CONFIG
    DOCKER_CONFIG=$(mktemp -d)
    trap 'rm -rf "$DOCKER_CONFIG"' EXIT
    image=ghcr.io/sini/xmsg
    printf '%s' "$GHCR_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
    docker load < .artifacts/oci/result-image
    tag=${image}:sha-$(git rev-parse --short HEAD)
    docker tag "${image}:latest" "$tag"
    # GHCR can briefly reject the manifest after accepting its layers.
    push_image() {
      for i in 1 2 3; do
        docker push "$1" && return 0
        sleep $((i * 10))
      done
      return 1
    }
    push_image "$tag"
    push_image "${image}:latest"
    ;;
  stage | verify-stage)
    [[ $(uname -sm) == 'Darwin arm64' && $sha == "$GITHUB_SHA" ]]
    [[ -z ${INPUT_EXPECTED_SHA:-} || $sha == "$INPUT_EXPECTED_SHA" ]]
    brew --version
    if [[ $1 == verify-stage ]]; then
      work=$(mktemp -d)
      trap 'rm -rf "$work"' EXIT
      archives=(.artifacts/staged-download/xmsg-*-arm64-macos.tar.gz)
      [[ ${#archives[@]} == 1 && -f ${archives[0]} ]]
      tar -xzf "${archives[0]}" -C "$work"
      /usr/bin/python3 packaging/homebrew/test_staging.py --binary "$work/bin/xmsg" --source-sha "$sha"
      exit
    fi
    /usr/bin/sw_vers
    /usr/bin/python3 --version
    /usr/bin/otool --version | head -n 2
    # Verify a portable Mach-O with Apple's linker and the pinned native toolchain.
    "$CI_RUSTUP" toolchain install 1.95.0 --profile minimal
    native=$("$CI_RUSTUP" which --toolchain 1.95.0 rustc)
    export PATH="${native%/*}:/usr/bin:$PATH"
    export XMSG_BUILD_REVISION=$sha CARGO_PROFILE_RELEASE_LTO=true CARGO_PROFILE_RELEASE_STRIP=symbols
    cargo build --release --locked --bin xmsg
    mkdir -m 0700 staging-out
    /usr/bin/python3 packaging/homebrew/package_staging.py \
      --repo-root . --binary target/release/xmsg --output-dir staging-out \
      --expected-sha "$sha" --workflow-head-sha "$GITHUB_SHA" \
      --run-number "$GITHUB_RUN_NUMBER" --repository "$GITHUB_REPOSITORY" \
      --repository-id "$GITHUB_REPOSITORY_ID" --head-repository-id "$GITHUB_REPOSITORY_ID" \
      --workflow-id 0 --workflow-path ".github/workflows/macos-staging.yml" \
      --run-id "$GITHUB_RUN_ID" --run-attempt "$GITHUB_RUN_ATTEMPT" \
      --artifact-name xmsg-macos-arm64-staging
    ;;
  *) exit 2 ;;
esac
