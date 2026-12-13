#!/usr/bin/env bash
set -euo pipefail
umask 077

INSTANCE=${1:?Usage: runner-once.sh INSTANCE}
[[ "$INSTANCE" =~ ^[a-z][a-z0-9-]{0,19}$ ]] || { echo 'Invalid instance' >&2; exit 2; }
BASE="/etc/ephemeral-runner/instances/$INSTANCE"
CONF="$BASE/config.env"
AUTH="$BASE/auth.curl.conf"
STATE_DIR="/var/lib/ephemeral-runner/$INSTANCE"
STATE_ID="$STATE_DIR/current-id"
STATE_IMAGE="$STATE_DIR/current-image"
RUNTIME=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
ENTRYPOINT="$RUNTIME/docker/entrypoint.sh"

# Shared file, parent-directory and config validation; no Docker/API access.
python3 "$RUNTIME/scripts/runner-cleanup.py" --instance "$INSTANCE" --validate-config
# The installer writes only validated root-controlled simple KEY=VALUE lines.
# These config files must never be writable by an unprivileged user.
# shellcheck source=/dev/null
source "$CONF"

[[ "$REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || exit 2
[[ "$RUNNER_PREFIX" =~ ^er-[a-z0-9-]{3,32}$ ]] || exit 2
[[ "$RUNNER_LABEL" =~ ^[a-z][a-z0-9-]{1,62}$ ]] || exit 2
[[ "$DOCKER_NETWORK" != bridge && "$DOCKER_NETWORK" != host && "$DOCKER_NETWORK" != none ]] || exit 2
[[ -n "$RUNNER_IMAGE" && "$RUNNER_IMAGE" != -* ]] || exit 2

# Persistent host-only maintenance gate. A request racing after this check
# may allow this one launch; maintenance never signals it or claims it stopped.
if [[ -e "$BASE/maintenance" || -L "$BASE/maintenance" ]]; then
    echo 'Maintenance armed; refusing replacement runner' >&2
    exit 75
fi

# Numeric/enum-only JSON policy; capture helper failure before any token request.
RESOURCE_OPTIONS=$(python3 "$RUNTIME/scripts/runner-resources.py" --instance "$INSTANCE")
RESOURCE_ARGS=()
PIN_IMAGE=true
while IFS= read -r option; do
    if [[ $PIN_IMAGE == true ]]; then RUNNER_IMAGE=$option; PIN_IMAGE=false
    else RESOURCE_ARGS+=("$option"); fi
done <<< "$RESOURCE_OPTIONS"

# Validate all required Docker configuration before requesting a GitHub token.
[[ $(docker network inspect --format '{{.Driver}}' "$DOCKER_NETWORK") == bridge ]] || {
    echo 'Expected an existing dedicated Docker bridge network' >&2; exit 2;
}
docker image inspect "$RUNNER_IMAGE" >/dev/null

TOKEN=$(
    curl -fsS --connect-timeout 5 --max-time 20 \
      --config "$AUTH" -X POST \
      -H 'Accept: application/vnd.github+json' \
      "https://api.github.com/repos/$REPOSITORY/actions/runners/registration-token" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])'
)

NAME="${RUNNER_PREFIX}-$(date +%s)-$$"
install -d -o root -g root -m 0700 "$STATE_DIR"
printf '%s\n' "$NAME" > "$STATE_DIR/current-name"
rm -f -- "$STATE_ID"
rm -f -- "$STATE_IMAGE"
[[ "$RUNNER_IMAGE" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo 'Pinned launch image must be immutable sha256 id' >&2; exit 2; }
printf '%s\n' "$RUNNER_IMAGE" > "$STATE_IMAGE"

# Backstop if docker run exits unexpectedly. Host cleanup is responsible
# for API deregistration and state removal; this trap never removes state.
cleanup() {
    local cid=
    local inspect=
    local live_id=
    local live_instance=
    [[ -f "$STATE_ID" ]] || return 0
    cid=$(<"$STATE_ID")
    [[ "$cid" =~ ^[0-9a-f]{12,64}$ ]] || return 0
    inspect=$(docker container inspect --format '{{.Id}} {{index .Config.Labels "io.ephemeral-runner.instance"}}' "$cid" 2>/dev/null || true)
    read -r live_id live_instance <<< "$inspect"
    [[ "$live_id" == "$cid" && "$live_instance" == "$INSTANCE" ]] || return 0
    docker rm -f "$cid" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Registration token never appears in docker inspect, arguments, or container
# environment. Only a root-owned script is bind-mounted, read-only.
printf '%s\n' "$TOKEN" | docker run --rm -i \
    --init \
    --name "$NAME" \
    --cidfile "$STATE_ID" \
    --label "io.ephemeral-runner.instance=$INSTANCE" \
    --network "$DOCKER_NETWORK" \
    --user 10001:10001 \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    "${RESOURCE_ARGS[@]}" \
    -e RUNNER_URL="https://github.com/$REPOSITORY" \
    -e RUNNER_NAME="$NAME" \
    -e RUNNER_LABELS="$RUNNER_LABEL" \
    -e RUNNER_MANUALLY_TRAP_SIG=1 \
    --mount "type=bind,src=$ENTRYPOINT,dst=/runner-entrypoint.sh,readonly" \
    --entrypoint /bin/bash \
    "$RUNNER_IMAGE" /runner-entrypoint.sh
