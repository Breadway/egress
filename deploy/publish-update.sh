#!/bin/sh
# Sign a generic egress release locally and upload it to the update service.
#
#   ./deploy/publish-update.sh --binary dist/egress-linux-amd64 --os linux \
#       --arch amd64 --version 0.3.0 [--stable] [--force] [--notes "text"]
#
# A release goes to the canary devices only, listed in canary.txt on the
# server. Send it to everyone with ./deploy/promote-update.sh, or skip the
# canary step with --stable. The signing key never leaves this machine.
set -eu

key_file="${EGRESS_UPDATE_KEY:-$HOME/.keys/egress-update-signing.key}"
binary=""
goos=""
goarch=""
version=""
force=""
notes=""
stable=0
host="${EGRESS_HOST:-charon}"
dir="/var/lib/egress-updates"

while [ $# -gt 0 ]; do
    case "$1" in
        --binary) binary="$2"; shift 2 ;;
        --os) goos="$2"; shift 2 ;;
        --arch) goarch="$2"; shift 2 ;;
        --version) version="$2"; shift 2 ;;
        --stable) stable=1; shift ;;
        --force) force="--force"; shift ;;
        --notes) notes="$2"; shift 2 ;;
        --key-file) key_file="$2"; shift 2 ;;
        --host) host="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

[ -n "$binary" ] && [ -n "$goos" ] && [ -n "$goarch" ] && [ -n "$version" ] || {
    echo "need --binary, --os, --arch and --version" >&2
    exit 2
}
[ -r "$key_file" ] || { echo "no signing key at $key_file" >&2; exit 2; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

go run . update-sign \
    --key-file "$key_file" \
    --binary "$binary" \
    --os "$goos" \
    --arch "$goarch" \
    --version "$version" \
    $force \
    ${notes:+--notes "$notes"} \
    --out "$stage"

track=stable
if [ "$stable" -eq 0 ]; then
    track=canary
    mkdir "$stage/manifests/canary"
    mv "$stage/manifests/$goos-$goarch.json" "$stage/manifests/canary/"
fi

# Blobs first, so no device sees a manifest whose file is not there yet.
chmod -R a+rX "$stage"
for part in blobs manifests; do
    tar -C "$stage" --owner=0 --group=0 -cf - "$part" |
        ssh "$host" "sudo -n mkdir -p $dir && sudo -n tar -C $dir --no-overwrite-dir -xf -"
done

echo "published $version for $goos/$goarch to $track"
