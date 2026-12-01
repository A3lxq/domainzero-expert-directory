#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build of BOTH of this
# box's original hosts ("directory", a real Samba AD DC; "search-intranet",
# an internal-only Flask app with a NoSQL operator-injection auth bypass)
# onto this one guest -- a direct translation of
# docker/directory/entrypoint.sh + docker/search-intranet/app.py (see
# ctf-orchestrator/boxes-src/domainzero-expert-directory/docker/).
#
# MULTI-HOST -> SINGLE-VM DESIGN NOTE (same pattern as
# domainzero-master-twosites' own vm/README.md -- read that first if
# this is your first multi-host box): the Docker/K8s build needs
# directory/tcp_relay.py purely because search-intranet has no
# published port of its own under either backend -- without a relay, a
# real external player would have no network path to it at all. A
# single VM has no such restriction: search-intranet's Flask app just
# listens directly on port 8080 (the same port the Docker build's own
# relay forwarded onto it) on this one guest, published the normal
# way. No relay process is needed or present here.
#
# NOT safely re-runnable against an already-provisioned domain --
# rebuild the disk from scratch (create-disk.sh --force) to retry.
#
# Flags are STATIC (release-secret-derived), same convention as every
# other box in this series.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"

flag() { python3 /tmp/app/generate_flags.py "$1"; }

REALM="DOMAINZERO.LOCAL"
DOMAIN="DOMAINZERO"
BASE_DN="DC=domainzero,DC=local"
ADMIN_BOOTSTRAP_PASSWORD="Dir3ctory-Provision-Only-2026!"  # provisioning-only, never meant to be found by a player

JCARTER_USER="jcarter"
# Fixed/narrative -- same value search-intranet's own app.py hard-codes as
# jcarter's "directory_password" record, so the NoSQL-injection login on
# that app hands back a real, working AD password for this account.
JCARTER_PASSWORD="Meridian-Newhire-24!"

SVC_REPORTS_USER="svc-reports"
# Fixed but NEVER written to any share, attribute, or log a player can
# reach -- by design, svc-reports is not directly compromisable by
# jcarter through any normal means. The only way to a usable
# svc-reports credential is the ForceChangePassword abuse below.
SVC_REPORTS_ORIGINAL_PASSWORD="R3ports-0rig-Unknown-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"

echo "========================================================="
echo "== PART 1: directory -- real Samba AD DC"
echo "========================================================="

echo "== Stopping the package's own auto-started standalone smbd/nmbd/winbind =="
sudo systemctl stop smbd nmbd winbind 2>/dev/null || true
sudo systemctl disable smbd nmbd winbind 2>/dev/null || true
sudo systemctl mask smbd nmbd winbind 2>/dev/null || true
sudo pkill -9 -f '/usr/sbin/smbd' 2>/dev/null || true
sudo pkill -9 -f '/usr/sbin/nmbd' 2>/dev/null || true
sudo rm -f /run/samba/smbd.pid /run/samba/nmbd.pid

echo "[*] Provisioning the DOMAINZERO domain..."
sudo rm -f /etc/samba/smb.conf
sudo samba-tool domain provision \
    --use-rfc2307 \
    --realm="${REALM}" \
    --domain="${DOMAIN}" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="${ADMIN_BOOTSTRAP_PASSWORD}" | sudo tee /tmp/provision.log >/dev/null

echo "[*] Creating domain accounts..."
sudo samba-tool user create "${JCARTER_USER}" "${JCARTER_PASSWORD}" >/dev/null
sudo samba-tool user create "${SVC_REPORTS_USER}" "${SVC_REPORTS_ORIGINAL_PASSWORD}" >/dev/null

JCARTER_SID=$(sudo samba-tool user show "${JCARTER_USER}" 2>/dev/null | awk -F': ' '/^objectSid:/ {print $2}')
echo "[*] jcarter's SID: ${JCARTER_SID}"

# --- THE misconfiguration -------------------------------------------------
# Grant jcarter the User-Force-Change-Password extended right (GUID
# 00299570-246d-11d0-a768-00aa006e0529) over svc-reports, by adding an
# explicit object-specific ACE directly to svc-reports's own
# nTSecurityDescriptor -- the real AD ACL-abuse primitive this tier is
# built around (BloodHound calls this edge "ForceChangePassword"). Same
# empirically-confirmed Samba behavior as the Docker build's own
# entrypoint.sh documents (dsacl set genuinely rewrites the SD; jcarter
# can reset svc-reports's password off this ACE alone; jcarter cannot do
# the same against an unrelated account).
sudo samba-tool dsacl set \
    --objectdn="CN=${SVC_REPORTS_USER},CN=Users,${BASE_DN}" \
    --sddl="(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;${JCARTER_SID})" >/dev/null

echo "[*] Installing samba as a real systemd service (survives reboot) =="
sudo systemctl unmask samba-ad-dc 2>/dev/null || true
sudo systemctl enable samba-ad-dc
sudo systemctl start samba-ad-dc

echo "== Waiting for samba to come up =="
# A real AD DC's systemd unit can take well over 30s to actually open
# its LDAP port once started, especially under a loaded host/TCG (no
# hardware acceleration) -- confirmed directly: one build run here took
# close to a minute between `systemctl start` and the port actually
# accepting connections. 120 one-second attempts gives real headroom
# without masking a genuine failure (the ldapmodify calls right after
# this will still fail loudly if samba never comes up at all).
for i in $(seq 1 120); do
    timeout 1 bash -c "echo > /dev/tcp/127.0.0.1/389" 2>/dev/null && break
    sleep 1
done
sleep 2

ldap_set_attr() {
    local dn="$1" attr="$2" value="$3"
    cat > /tmp/mod.ldif <<EOF
dn: ${dn}
changetype: modify
replace: ${attr}
${attr}: ${value}
EOF
    LDAPTLS_REQCERT=never ldapmodify -x \
        -D "CN=Administrator,CN=Users,${BASE_DN}" -w "${ADMIN_BOOTSTRAP_PASSWORD}" \
        -H ldaps://127.0.0.1 -f /tmp/mod.ldif >/dev/null
}

# Flag 5: svc-reports's own `description` -- the reward for authenticating
# as jcarter and actually inspecting svc-reports (its nTSecurityDescriptor,
# read via the Microsoft SD_FLAGS control), discovering the
# ForceChangePassword ACE sitting on it. Deliberately NOT gated any
# further -- this is the discovery step, not the exploit itself.
ldap_set_attr "CN=${SVC_REPORTS_USER},CN=Users,${BASE_DN}" description "$(flag 5)"
# Flag 10: the finale -- "Domain Admins"'s own `info` attribute, the
# AD-native capstone (no Linux shell needed at all). Intended path: reach
# it authenticated as svc-reports, having earned that identity via the
# ACL abuse above. Samba's dsdb "acl" module does not filter ordinary
# attribute reads by the object's DACL, so this is technically reachable
# by any authenticated domain bind -- a known Samba AD DC limitation, not
# a design oversight specific to this box (same caveat the Docker build's
# own entrypoint.sh documents).
ldap_set_attr "CN=Domain Admins,CN=Users,${BASE_DN}" info "$(flag 10)"

echo "== Custom file shares, backed by the domain's own accounts =="
sudo mkdir -p /srv/shares/staff-notices /srv/shares/reports-archive /srv/shares/it-vault
sudo cp /tmp/shares/staff-notices/welcome.txt /tmp/shares/staff-notices/app-rollout.txt /srv/shares/staff-notices/
sudo cp /tmp/shares/reports-archive/readme.txt /tmp/shares/reports-archive/quarterly-notes.txt /srv/shares/reports-archive/
sudo cp /tmp/shares/it-vault/handoff.txt /tmp/shares/it-vault/closing-note.txt /srv/shares/it-vault/

sudo sed -i "s/FLAG1_PLACEHOLDER/$(flag 1)/" /srv/shares/staff-notices/welcome.txt
sudo sed -i "s/FLAG2_PLACEHOLDER/$(flag 2)/" /srv/shares/staff-notices/app-rollout.txt
sudo sed -i "s/FLAG6_PLACEHOLDER/$(flag 6)/" /srv/shares/reports-archive/readme.txt
sudo sed -i "s/FLAG7_PLACEHOLDER/$(flag 7)/" /srv/shares/reports-archive/quarterly-notes.txt
sudo sed -i "s/FLAG8_PLACEHOLDER/$(flag 8)/" /srv/shares/it-vault/handoff.txt
sudo sed -i "s/FLAG9_PLACEHOLDER/$(flag 9)/" /srv/shares/it-vault/closing-note.txt
sudo chmod -R a+rX /srv/shares

sudo tee -a /etc/samba/smb.conf >/dev/null <<EOF

[staff-notices]
    path = /srv/shares/staff-notices
    guest ok = yes
    browseable = yes
    read only = yes

[reports-archive]
    path = /srv/shares/reports-archive
    guest ok = no
    browseable = no
    read only = yes
    valid users = ${DOMAIN}\\${SVC_REPORTS_USER}, ${DOMAIN}\\Administrator

[it-vault]
    path = /srv/shares/it-vault
    guest ok = no
    browseable = no
    read only = yes
    valid users = ${DOMAIN}\\${SVC_REPORTS_USER}, ${DOMAIN}\\Administrator
EOF

sudo smbcontrol all reload-config >/dev/null 2>&1 || true

echo "========================================================="
echo "== PART 2: search-intranet -- internal staff-directory search tool"
echo "========================================================="

echo "== Python venv + the app's real pip dependency (Flask) =="
sudo python3 -m venv /opt/venv
sudo /opt/venv/bin/pip install -q --no-cache-dir -r /tmp/app/requirements.txt

echo "== Deploying the app source, run as an UNPRIVILEGED account (matches =="
echo "== the Docker build -- the NoSQL-injection bug never hands you root or =="
echo "== a Linux shell at all; the real privesc is the AD ForceChangePassword =="
echo "== ACL abuse above, driven entirely over LDAP) =="
sudo id -u svc >/dev/null 2>&1 || sudo useradd -m -s /usr/sbin/nologin svc
sudo mkdir -p /opt/app
sudo cp /tmp/app/app.py /tmp/app/generate_flags.py /opt/app/
sudo chown -R svc:svc /opt/app

# Published on port 8080 directly -- the Docker build's own front-door
# relay (directory/tcp_relay.py) forwards its port 8080 onto
# search-intranet:5000 purely because search-intranet has no published
# port of its own under that backend; a single VM has no such
# restriction, so this app just listens on 8080 itself. See this
# script's own header comment.
sudo sed -i 's/port=5000/port=8080/' /opt/app/app.py

sudo tee /etc/systemd/system/dz-search-intranet.service >/dev/null <<EOF
[Unit]
Description=domainzero-expert-directory -- Search Intranet
After=network.target

[Service]
ExecStart=/opt/venv/bin/python3 /opt/app/app.py
WorkingDirectory=/opt/app
Environment=CTF_SECRET=${CTF_SECRET}
Restart=always
User=svc

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now dz-search-intranet

echo "Done."
