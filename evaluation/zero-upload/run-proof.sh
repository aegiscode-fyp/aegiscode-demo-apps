#!/usr/bin/env bash
# Zero-upload proof (evaluation step F). Needs Docker and a built aegiscode checkout.
#
#   ./evaluation/zero-upload/run-proof.sh /path/to/aegiscode
#
# Part 1: the AegisCode MCP server runs in a container with --network none (loopback only) and
# goes through scan_static, get_findings, preview_upload and upload_findings. The "platform" is a
# local stand-in that saves exactly what it receives. A tcpdump sidecar in the same network
# namespace records every packet of the MCP server, and a docker shim logs every docker command.
#
# Part 2: AegisCode's DAST engine scans the canary app; ZAP runs on its own bridge network and a
# tcpdump sidecar in ZAP's network namespace records every packet ZAP sends.
set -euo pipefail

AEGIS="$(cd "${1:?usage: run-proof.sh <aegiscode dir>}" && pwd)"
Z="$(cd "$(dirname "$0")" && pwd)"
R="$Z/results"
RUN="$R/run"
NETSHOOT=nicolaka/netshoot:v0.13
NODE=node:22-bookworm-slim
UIDGID="$(id -u):$(id -g)"
SOCK_GID="$(stat -c %g /var/run/docker.sock)"
DOCKER_BIN="$(command -v docker)"

cleanup() {
  docker rm -f aegis-proof aegis-proof-tcpdump aegis-proof-zap-tcpdump >/dev/null 2>&1 || true
  [ -n "${APP1:-}" ] && kill "$APP1" 2>/dev/null || true
  [ -n "${APP2:-}" ] && kill "$APP2" 2>/dev/null || true
  [ -n "${WATCH:-}" ] && kill "$WATCH" 2>/dev/null || true
}
trap cleanup EXIT

rm -rf "$R" && mkdir -p "$RUN"
cp -r "$Z/canary-app" "$RUN/canary-app"
chmod 777 "$R"
{
  git -C "$AEGIS" rev-parse --short HEAD
  git -C "$AEGIS" status --porcelain -- packages | grep -q . && echo dirty || echo clean
} > "$R/aegiscode-version.txt"

echo "== Part 1: MCP server in an isolated network namespace"
docker run -d --name aegis-proof --network none --user "$UIDGID" --group-add "$SOCK_GID" \
  -e HOME=/tmp -e DOCKER_LOG="$R/part1-docker-commands.log" \
  -v "$AEGIS:$AEGIS:ro" -v "$Z:$Z" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$DOCKER_BIN:/usr/local/bin/docker-real:ro" -v "$Z/docker-shim.sh:/usr/local/bin/docker:ro" \
  "$NODE" sleep infinity >/dev/null
docker run -d --name aegis-proof-tcpdump --net=container:aegis-proof -v "$R:/out" "$NETSHOOT" \
  tcpdump -i any -nn -U -w /out/part1-mcp.pcap >/dev/null
sleep 2
docker inspect -f '{{.HostConfig.NetworkMode}}' aegis-proof > "$R/part1-network-mode.txt"
docker exec aegis-proof sh -c 'ip -o addr 2>/dev/null || cat /proc/net/dev' > "$R/part1-interfaces.txt" || true
docker exec -d aegis-proof node "$Z/fake-platform.mjs" "$R/upload-received.json"
sleep 1
docker exec aegis-proof node "$Z/scenario.mjs" "$AEGIS" "$RUN/canary-app" "$R/tool-outputs.json"
sleep 2
docker rm -f aegis-proof-tcpdump aegis-proof >/dev/null

echo "== Part 2: DAST scan, ZAP on its own network"
# The canary app listens on loopback (for the engine's reachability check) and on the docker0
# address, which is where host.docker.internal points from ZAP's bridge network.
DOCKER0="$(ip -4 -o addr show docker0 | awk '{print $4}' | cut -d/ -f1)"
HOST=127.0.0.1 PORT=3555 node "$RUN/canary-app/src/server.js" & APP1=$!
HOST="$DOCKER0" PORT=3555 node "$RUN/canary-app/src/server.js" & APP2=$!
sleep 1
# Attach a tcpdump sidecar to ZAP's network namespace as soon as the container starts.
(
  docker events --filter event=start --filter type=container --format '{{.Actor.Attributes.name}}' |
    while read -r name; do
      case "$name" in
        aegiscode-zap-*)
          docker inspect -f '{{.HostConfig.NetworkMode}} {{json .Args}}' "$name" > "$R/part2-zap-container.txt"
          docker run -d --name aegis-proof-zap-tcpdump --net="container:$name" -v "$R:/out" "$NETSHOOT" \
            tcpdump -i any -nn -U -w /out/part2-zap.pcap >/dev/null
          ;;
      esac
    done
) & WATCH=$!
node "$Z/dast-proof.mjs" "$AEGIS" http://127.0.0.1:3555/ "$R/dast-result.json"
sleep 1
docker rm -f aegis-proof-zap-tcpdump >/dev/null 2>&1 || true

echo "== Analysis"
docker run --rm -v "$R:/out" "$NETSHOOT" chown -R "$UIDGID" /out
node "$Z/analyse.mjs" "$R"
