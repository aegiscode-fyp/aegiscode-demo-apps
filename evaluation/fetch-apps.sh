#!/usr/bin/env bash
# Downloads the public apps at the exact commits the ground truth was written against, into
# evaluation/apps/ (not committed). Run it again to reset them.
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

fetch juice-shop juice-shop/juice-shop bbcf269708853b5b0456566e66f812e9104117cc
fetch NodeGoat OWASP/NodeGoat c5cb68a7084e4ae7dcc60e6a98768720a81841e8
fetch dvna appsecco/dvna 9ba473add536f66ac9007966acb2a775dd31277a
