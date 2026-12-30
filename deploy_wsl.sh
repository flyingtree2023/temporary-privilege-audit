#!/usr/bin/env bash
set -euo pipefail

source_dir=$(cd -- "$(dirname -- "$0")" && pwd)
deployment_root="$HOME/security-identity-lab"
mkdir -p -- "$deployment_root"
deployment=$(mktemp -d "$deployment_root/release.XXXXXXXX")
output=$(mktemp -d "$source_dir/wsl-evidence.XXXXXXXX")

install -m 600 "$source_dir/lab.py" "$source_dir/detection.py" \
    "$source_dir/run_exercise.py" "$deployment/"
set +e
python3 -B "$deployment/run_exercise.py" --output "$deployment/evidence"
status=$?
set -e
for artifact in results.json findings.json timeline.jsonl; do
    if [[ -f "$deployment/evidence/$artifact" ]]; then
        cp -- "$deployment/evidence/$artifact" "$output/"
    fi
done
if [[ -d "$deployment/evidence/feeds" ]]; then
    cp -r -- "$deployment/evidence/feeds" "$output/"
fi
(. /etc/os-release && printf '%s\n' "$PRETTY_NAME") > "$output/ubuntu-version.txt"
printf 'Deployment: %s\nEvidence: %s\n' "$deployment" "$output"
exit "$status"
