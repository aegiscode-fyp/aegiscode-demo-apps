#!/usr/bin/env bash
# Downloads the second set of held-out apps at the commits their ground truth was written
# against, into evaluation/holdout2/apps/ (not committed).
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
fetch dvws-node snoopysecurity/dvws-node 4221c04f132960a0ccca4bf5aa5f3a9f53172778
fetch DVSA OWASP/DVSA c04e0a536ac54db8f732144be92b5f208169f8c4
fetch vuln-nodejs-app payatu/vuln-nodejs-app bc3c90920ba4e1c668d954e5027d9ca814d2d5c6
