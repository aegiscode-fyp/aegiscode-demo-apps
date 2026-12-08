#!/usr/bin/env bash
# Downloads the held-out apps at the commits their ground truth was written against, into
# evaluation/holdout/apps/ (not committed).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p apps

fetch() { # <folder> <repo> <commit>
  local dir="apps/$1"
  rm -rf "$dir"
  git init -q "$dir"
  git -C "$dir" fetch -q --depth 1 "https://github.com/$2.git" "$3"
  git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
  echo "$1: $2 @ $(git -C "$dir" rev-parse --short HEAD)"
}

fetch vulnerable-node cr0hn/vulnerable-node d68f2a3c9277ece2c2feb9976052033bdecd7fbe
fetch nodejs-goof snyk-labs/nodejs-goof add14ba59e98240d9e00a235dd7d42cd61ae9912
