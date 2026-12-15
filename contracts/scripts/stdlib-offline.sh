#!/bin/sh
# Put the pinned Aiken stdlib into Aiken's package cache from a git clone,
# for machines that reach github.com over git but not the GitHub API or
# its zipballs (the cloud sessions this was written in). Aiken then
# resolves the dependency "from cache" and builds offline.
#
#   scripts/stdlib-offline.sh            # the version aiken.toml pins
#
# Needs git. Anywhere Aiken can download, this is not needed.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n '/aiken-lang\/stdlib/,/source/s/^version = "\(.*\)"/\1/p' "$here/aiken.toml")
[ -n "$version" ] || { echo "no stdlib version in aiken.toml" >&2; exit 1; }

case "$(uname -s)" in
  Darwin) cache="$HOME/Library/Caches/aiken/packages" ;;
  *) cache="${XDG_CACHE_HOME:-$HOME/.cache}/aiken/packages" ;;
esac
mkdir -p "$cache"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$version" \
  https://github.com/aiken-lang/stdlib.git "$work/stdlib"
# Aiken drops the first path component of every entry, as in a GitHub
# zipball.
git -C "$work/stdlib" archive --format=zip --prefix="stdlib-$version/" \
  -o "$cache/aiken-lang-stdlib-$version.zip" HEAD
echo "cached aiken-lang/stdlib $version in $cache"
