#!/usr/bin/env bash
# One command for a release: build the generic targets from a tagged commit,
# assert their embedded values, sign them and publish them to the canary
# devices, then print every checksum.
#
#   ./deploy/release.sh --version 0.5.21
#   ./deploy/promote-update.sh --version 0.5.21   # once a canary reports it
#
# The commit is tagged client-v<version>. Plain v<version> tags belong to the
# desktop app and start its release build.
#
# The builds embed no credentials: each device makes its own key when it
# enrolls, and an update reuses the identity already on disk.
#
# Rollback: republish the previous dist binary at its own version:
#   ./deploy/publish-update.sh --binary dist/egress-windows-amd64-<old>.exe \
#       --os windows --arch amd64 --version <old> --stable --force
set -euo pipefail

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*"; }

version=""
while [ $# -gt 0 ]; do
    case "$1" in
        --version) version="$2"; shift 2 ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

[ -n "$version" ] || die "--version is required"
remote="${EGRESS_REMOTE:-https://github.com/Breadway/egress.git}"
tag="client-v$version"
[ -z "$(git status --porcelain)" ] || die "the tree has uncommitted changes; a release must be a commit"
git fetch -q "$remote" main
git merge-base --is-ancestor HEAD FETCH_HEAD || die "HEAD is not on main"
if git ls-remote --exit-code --tags "$remote" "refs/tags/$tag" >/dev/null; then
    die "$tag already exists; pick a new version"
fi
update_key=$(tr -d ' \t\r\n' < "$HOME/.keys/egress-update-public.key") \
    || die "missing ~/.keys/egress-update-public.key"

# Windows Authenticode. Signing has to happen before publish-update.sh: the
# update manifest holds the SHA-256 of the exact file we ship, so signing after
# publishing would make every device reject the release. Skipped unless a
# certificate is configured, so an unsigned build still works.
sign_windows() {
    local path="$1"
    [ -n "${EGRESS_SIGN_PFX:-}" ] || return 0
    command -v osslsigncode >/dev/null 2>&1 \
        || die "EGRESS_SIGN_PFX is set but osslsigncode is not installed"
    [ -n "${EGRESS_SIGN_PFX_PASS:-}" ] \
        || die "EGRESS_SIGN_PFX_PASS is required with EGRESS_SIGN_PFX"
    note "signing $(basename "$path")"
    osslsigncode sign \
        -pkcs12 "$EGRESS_SIGN_PFX" -pass "$EGRESS_SIGN_PFX_PASS" \
        -h sha256 -n "egress" -i "${EGRESS_SIGN_URL:-https://bypass.breadway.dev}" \
        -ts "${EGRESS_SIGN_TSA:-http://timestamp.digicert.com}" \
        -in "$path" -out "$path.signed" \
        || die "signing $(basename "$path") failed"
    osslsigncode verify -in "$path.signed" >/dev/null 2>&1 \
        || die "signature on $(basename "$path") did not verify"
    mv "$path.signed" "$path"
}

note "building generic targets for $version"
./build.sh --no-key --os windows --version "$version" --update-key "$update_key" \
    --out "dist/egress-windows-amd64-$version.exe" --quiet
./build.sh --no-key --os linux --version "$version" --update-key "$update_key" \
    --out "dist/egress-linux-amd64-$version" --quiet

sign_windows "dist/egress-windows-amd64-$version.exe"

note "publishing to the canary devices"
./deploy/publish-update.sh --binary "dist/egress-windows-amd64-$version.exe" \
    --os windows --arch amd64 --version "$version" --notes "release $version"
./deploy/publish-update.sh --binary "dist/egress-linux-amd64-$version" \
    --os linux --arch amd64 --version "$version" --notes "release $version"

git tag -a "$tag" -m "egress client $version"
git push -q "$remote" "refs/tags/$tag"

note ""
note "checksums"
( cd dist && sha256sum "egress-windows-amd64-$version.exe" "egress-linux-amd64-$version" 2>/dev/null )
note ""
note "$version is on the canary devices; promote it with ./deploy/promote-update.sh --version $version"
