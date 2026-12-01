#!/usr/bin/env bash
# provision.sh — runs ON THE HOST. Copies both original hosts' own
# content ("directory"'s custom shares; "search-intranet"'s Flask app)
# and remote-provision.sh into the VM and runs it there.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2223
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)

echo "== Waiting for SSH =="
for i in $(seq 1 60); do
  if ssh "${SSH_OPTS[@]}" "$HOST" 'echo ok' >/dev/null 2>&1; then
    echo "SSH is up."
    break
  fi
  sleep 5
  [ "$i" -eq 60 ] && { echo "VM never came up over SSH after 5 minutes." >&2; exit 1; }
done

echo "== Waiting for cloud-init to fully finish =="
ssh "${SSH_OPTS[@]}" "$HOST" 'sudo cloud-init status --wait'

RELEASE_SECRET=$(cat ../organizer/release-secret.txt)

echo "== Copying directory's shares content, search-intranet's app, and remote-provision.sh =="
ssh "${SSH_OPTS[@]}" "$HOST" 'mkdir -p /tmp/shares/staff-notices /tmp/shares/reports-archive /tmp/shares/it-vault /tmp/app'
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/shares/staff-notices/welcome.txt ../docker/shares/staff-notices/app-rollout.txt "$HOST:/tmp/shares/staff-notices/"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/shares/reports-archive/readme.txt ../docker/shares/reports-archive/quarterly-notes.txt "$HOST:/tmp/shares/reports-archive/"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/shares/it-vault/handoff.txt ../docker/shares/it-vault/closing-note.txt "$HOST:/tmp/shares/it-vault/"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  ../docker/search-intranet/app.py ../flags/generate_flags.py ../docker/search-intranet/requirements.txt "$HOST:/tmp/app/"
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  scripts/remote-provision.sh "$HOST:/tmp/"

echo "== Running remote-provision.sh =="
# RELEASE_SECRET is passed over the SSH session's environment only --
# never written into remote-provision.sh itself (that file is public).
ssh "${SSH_OPTS[@]}" "$HOST" "RELEASE_SECRET='$RELEASE_SECRET' bash /tmp/remote-provision.sh"

echo "Done. Next: ./scripts/verify.sh"
