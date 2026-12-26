#!/usr/bin/env bash
# Send the canary release to every device.
#
#   ./deploy/promote-update.sh --version 0.5.21 [--unverified]
#
# Refuses until a canary device has reported a working install of that version,
# for each target being promoted. --unverified skips that check.
set -euo pipefail

host="${EGRESS_HOST:-charon}"
version=""
unverified=0
while [ $# -gt 0 ]; do
    case "$1" in
        --version) version="$2"; shift 2 ;;
        --unverified) unverified=1; shift ;;
        -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "need --version X.Y.Z" >&2; exit 2; }

ssh "$host" "sudo -n python3 - '$version' '$unverified'" <<'PY'
import glob, hashlib, json, os, shutil, sys

version, unverified = sys.argv[1], sys.argv[2] == "1"
root = "/var/lib/egress-updates"
canaries = set()
if os.path.exists(f"{root}/canary.txt"):
    canaries = {l.split()[0] for l in open(f"{root}/canary.txt") if l.strip() and l[0] != "#"}

working = set()
for path in glob.glob("/var/lib/bypass/reports/*.json"):
    r = json.load(open(path))["report"]
    device = hashlib.sha256(("egress-update:" + r["pubkey"]).encode()).hexdigest()[:32]
    if device in canaries and r["version"] == version and r["status"] == "functional" and not r["error"]:
        working.add(r["os"])

ready = []
for path in sorted(glob.glob(f"{root}/manifests/canary/*.json")):
    m = json.load(open(path))
    if m["version"] == version:
        ready.append((path, m["os"]))
if not ready:
    sys.exit(f"no canary release {version}")
missing = [goos for _, goos in ready if goos not in working]
if missing and not unverified:
    sys.exit(f"no canary device reports a working {version} on: {', '.join(missing)}")
for path, goos in ready:
    dest = f"{root}/manifests/{os.path.basename(path)}"
    shutil.copy2(path, dest + ".tmp")
    os.replace(dest + ".tmp", dest)
    # New applicants get the same build.
    m = json.load(open(dest))
    name = f"egress-{m['os']}-{m['arch']}-{version}" + (".exe" if goos == "windows" else "")
    installer = f"/var/lib/bypass/binaries/{name}"
    shutil.copy(f"{root}/blobs/{m['sha256']}", installer + ".tmp")
    os.chmod(installer + ".tmp", 0o600)
    shutil.chown(installer + ".tmp", "bypass", "bypass")
    os.replace(installer + ".tmp", installer)
    os.utime(installer)
    print(f"{version} for {goos} is now offered to every device")
PY
