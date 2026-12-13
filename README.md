# Domain Zero Directory -- Directory

![banner](banner.jpeg)

**Difficulty: Expert tier.** The fifth box of **Domain Zero
Directory**, a new 8-tier red-team game -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating on-prem corporate red-team engagement
against the fictional "Meridian Systems" enterprise.

This box: a real Samba AD DC (`directory`) is misconfigured with a
genuine ForceChangePassword ACE, granting a low-privilege domain user
the right to reset a higher-privilege service account's password --
discovered via an authenticated LDAP read of the target's own
security descriptor, exploited with a plain `ldapmodify`. The
low-privilege user's own credential is itself recovered via a NoSQL
operator-injection auth bypass on a supporting internal app
(`search-intranet`), which `directory` relays onto a published port so
the box stays completable end-to-end over its own published ports
alone. The finale reads a gated attribute on the `Domain Admins` group
itself, readable only with the privilege chain above. 10 real flags,
no decoys.

> "GHOST-0 was never closed. Whoever opened that ticket thought it was
> one account. It wasn't." — see [`STORY.md`](STORY.md) for the full
> case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/directory/`, `docker/search-intranet/`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a
git submodule under its own `boxes-src/domainzero-expert-directory/`.

To build and run it standalone for testing, build both images and run
them on a shared user-defined bridge network with `search-intranet`
given the network alias `search-intranet`:
```bash
docker network create dz-directory-test
docker build -t ctf-boxes/domainzero-expert-directory-search-intranet:latest -f docker/search-intranet/Dockerfile .
docker run -d --name search-intranet --network dz-directory-test --network-alias search-intranet \
    -e CTF_SECRET=<any-string> ctf-boxes/domainzero-expert-directory-search-intranet:latest

docker build -t ctf-boxes/domainzero-expert-directory-directory:latest -f docker/directory/Dockerfile .
docker run -d --name directory --network dz-directory-test --cap-add SYS_ADMIN --cap-add NET_ADMIN \
    -e CTF_SECRET=<any-string> \
    -p 445:445 -p 139:139 -p 389:389 -p 636:636 -p 88:88 -p 464:464 -p 53:53 -p 135:135 -p 3268:3268 -p 3269:3269 \
    -p 8080:8080 \
    ctf-boxes/domainzero-expert-directory-directory:latest
```

Note the required `--cap-add SYS_ADMIN --cap-add NET_ADMIN` on
`directory` -- a plain `docker run` without these will fail during
the AD domain provision step.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
