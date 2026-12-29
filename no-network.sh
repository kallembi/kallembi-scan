#!/usr/bin/env bash
# Shows that the program has no network code and cannot start other programs.
set -euo pipefail
cd "$(dirname "$0")"
bad=0
for os in linux darwin windows; do
  parts=$(GOOS=$os go list -deps .)
  for p in net net/http crypto/tls os/exec plugin; do
    if grep -qx "$p" <<<"$parts"; then echo "WRONG  $os: $p is inside"; bad=1; fi
  done
done
if grep -rnE 'os\.(Create|WriteFile|Remove|Rename|Mkdir|OpenFile|Chmod|StartProcess)|"(syscall|unsafe|C)"' --include=*.go --exclude=*_test.go .; then echo "WRONG  see above"; bad=1; fi
[ "$bad" = 0 ] || exit 1
echo "ok: no network code, starts no program, writes no file (Linux, Mac, Windows)"
