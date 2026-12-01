# VM / OVA -- Directory

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- the second **multi-host**
box in this VM series (see `domainzero-master-twosites/vm/README.md`
for the reference pattern this follows).

## Multi-host -> single-VM design

The original Docker/Kubernetes build uses two separate hosts:
`directory` (a real Samba AD DC, the only host with published ports)
and `search-intranet` (an internal-only Flask app with a NoSQL
operator-injection auth bypass, with *no* published port of its own
under either backend). Because `search-intranet` is otherwise
completely unreachable from outside, `directory` runs a tiny
protocol-unaware TCP relay (`tcp_relay.py`) forwarding its own port
8080 to `search-intranet:5000` -- without it, a real external player
would have no network path to flags 3-4 at all.

A single VM has no such restriction, so this VM runs **both hosts'
services directly on the one guest** instead:
- `directory`'s role (Samba AD DC, SMB shares, the ForceChangePassword
  ACL misconfiguration) -- unchanged from
  `domainzero-intermediate-domainedge`'s own proven pattern.
- `search-intranet`'s Flask app, listening directly on **port 8080**
  (the same port the Docker build's own relay forwarded onto it) --
  run as an **unprivileged** systemd service (`User=svc`); the NoSQL
  injection bug never hands you root or a Linux shell at all, only a
  leaked AD password. The real privesc is entirely AD-native: a
  genuine ForceChangePassword ACL abuse over LDAP.

`tcp_relay.py` itself is **not needed and not present** here -- there is
nothing to relay to; search-intranet's port is just published
directly. The security *property* the Docker build gets from container
network isolation (every bug must be reached over a real network
path, never assumed via shell access) holds exactly the same way
here, because a remote player only ever has network access to this VM
in the first place, regardless of whether "search-intranet" is a
second container or a second port on the same guest.

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

`verify.sh` drives the real exploit chain end-to-end: anonymous SMB
recon on `staff-notices` points at search-intranet, a genuine NoSQL
(MongoDB-style) operator-injection payload (`{"password": {"$ne":
null}}`) bypasses `search-intranet`'s login and hands back jcarter's
real AD password, an authenticated LDAP read of svc-reports's own
attributes reveals the ForceChangePassword ACE jcarter holds over it,
and the finale is a real **ForceChangePassword** AD ACL abuse -- a
plain `ldapmodify` `unicodePwd` MODIFY_REPLACE, bound as jcarter, no
old password required or known -- which hands over a working
svc-reports credential and, with it, two gated SMB shares and the
AD-native capstone attribute on Domain Admins itself.

**This follows the reference pattern `domainzero-master-twosites/vm/README.md`
documents** -- read that first if this is your first multi-host box.

## Layout

```
vm/
    images/            base cloud image (downloaded, gitignored, large)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    scripts/
        box.sh                full build in one command (create -> boot
                               -> provision -> verify -> export -> OVA)
        create-disk.sh         build the disk + seed from the base image
        boot-vm.sh             start the VM (host-only networking, 2GB RAM
                               -- a real AD DC needs more than the 1GB
                               default every simple single-host box uses)
        stop-vm.sh             clean shutdown
        provision.sh           (host) deploy both "hosts'" own content via SSH
        remote-provision.sh    (runs inside the VM) actual setup logic for
                               BOTH original hosts -- see the design note
                               above. NOT safely re-runnable against an
                               already-provisioned domain -- rebuild the
                               disk from scratch (create-disk.sh --force)
                               to retry.
        verify.sh               proves all 10 flags work, over SSH, incl.
                               the real NoSQL-injection login and the
                               ForceChangePassword ldapmodify exploit
        export-vm.sh            snapshot + flatten to a standalone qcow2
        export-ova.sh            package that into a standard OVA
```

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Or run the individual steps by hand (same sequence `box.sh` runs):
`create-disk.sh` -> `boot-vm.sh` -> `provision.sh` -> `verify.sh` ->
`export-vm.sh` -> `export-ova.sh`.

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait for boot -- a real AD DC takes longer than a simple
single-host box, budget a couple of minutes. Find its IP (depends on
your chosen networking mode) and browse to SMB (445/139), the
search-intranet app (8080), or SSH (22 for build-only key access only
-- there is no player-facing SSH foothold on this box; the finale is
entirely AD-native).

**This is an intentionally vulnerable machine. Import it only on an
isolated network.**
