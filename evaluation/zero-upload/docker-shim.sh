#!/bin/sh
# Logs every docker command AegisCode runs, then runs the real docker CLI.
printf '%s\n' "$*" >> "${DOCKER_LOG:-/tmp/docker-commands.log}"
exec /usr/local/bin/docker-real "$@"
