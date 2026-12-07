# Hardened local deployment (branch `hardened-runtime`)

How this fork runs ARTEX 0.7.x with a non-root panel. Everything here is local
deployment policy, not upstream code — it lives on this branch so `main` stays a
clean mirror of the upstream release.

## Shape

  panel (`artex:hardened`)          uid 10001:10001, read-only rootfs,
                                    cap_drop ALL, no docker socket
  runner (`artex-runner:local`)     root, read-only rootfs, cap_drop ALL +
                                    CHOWN/DAC_OVERRIDE, mounts only
                                    /var/run/docker.sock and the two data dirs
  worker (`artex-worker:local`)     per task, uid 10001, read-only rootfs,
                                    cap_drop ALL, per-task internal network
  egress proxy (`artex-egress-proxy:local`)
                                    per task, uid 10001, deny-by-default
                                    allowlist, JSONL audit outside the workspace

The panel and the worker share uid 10001 on purpose: the panel creates the
per-task run directories (`data/tasks/<id>/main`, `<id>/i<n>`) and the worker
writes into them. When the panel runs as any other uid, the worker cannot write
its own working directory (`mkdir` in `agent/worker.go` is 0775 and only the
root+executor path in `server/execpriv_unix.go` hands the group to 10001).

`ARTEX_ALLOW_UNISOLATED=1` is no longer needed on this branch. The startup
isolation self-test keys off "is this process root" (`server/isolation_unix.go`),
so a non-root panel always fails it; with `ARTEX_SANDBOX=required` the panel now
starts in the `sandboxed` isolation mode instead of `degraded`. That is accurate:
agent shells, custom command/script tools and stdio MCP servers are refused or
routed to `artex-runner`, and the file tools are `os.Root`-confined to the task
workspace, so no agent code runs in the panel process. The web UI banners
`degraded` only, so the per-page warning is gone.

The escape hatch is still accepted (it is harmless) and logs that it is not needed
in sandbox mode. Setting `ARTEX_SANDBOX=off` restores the old behaviour: the
self-test failure then needs `ARTEX_ALLOW_UNISOLATED=1` or startup stays
fail-closed. Real isolation comes from the worker container, not from a setuid
drop inside the panel.

## One-time host setup

    # ./data and ./keys must be owned by the panel uid
    chown -R 10001:10001 data keys
    chmod 0700 keys

    # runner token (compose refuses to start without it)
    grep -q '^ARTEX_RUNNER_TOKEN=.' .env || \
      printf 'ARTEX_RUNNER_TOKEN=%s\n' \
        "$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24)" >> .env

If sudo is not available interactively, run the ownership changes through the
Docker daemon:

    docker run --rm --user 0:0 -v "$PWD/data:/d" -v "$PWD/keys:/k" \
      --entrypoint sh artex:local -c 'chown -R 10001:10001 /d /k && chmod 0700 /k'

### Three permissions the uid change breaks, and how they are repaired

`data/` is now owned by 10001, so the host user loses access to its private
subdirectories (0700: evidence, tasks/<id>/cmd-output) and repo-walking tools
fail (`go test ./...` stops on `data/evidence`). Grant read access back with an
ACL, not ownership:

    # through the daemon, because the host user no longer owns these files
    docker run --rm --user 0:0 -v "$PWD/data:/d" debian:bookworm-slim sh -c \
      'apt-get update -qq && apt-get install -y -qq acl && \
       setfacl -R -m u:1000:rwX -m m::rwX /d && \
       setfacl -R -d -m u:1000:rwX -d -m m::rwX /d'

The `m::rwX` matters: on a 0700 directory setfacl recomputes the mask from the
owner-only group bits and the named-user entry becomes `#effective:---`, i.e.
present but useless. Set the mask explicitly. Same for `keys/`, where the host
user needs read-only access (`-m u:1000:rX -m m::rX`) so backups and
`go test ./...` can traverse it.

`skills/` is git content and must stay owned by the host user, but the panel
writes it (skill create/update endpoints). Grant the panel an ACL instead of
chowning the tree away from git:

    setfacl -R  -m u:10001:rwX skills
    setfacl -R -d -m u:10001:rwX skills

The LLM key is mounted as a file secret, and Docker keeps the host file's owner
and mode (0600). The panel is 10001, so it cannot read a key file owned by 1000
and `start.sh` logs "no Docker secret at /run/secrets/llm_api_key" while the LLM
calls fail. Keep the file private but readable by the panel:

    setfacl -m  u:10001:r ~/.config/artex/llm-key
    setfacl -m d:u:10001:r ~/.config/artex

## Build

    docker compose build artex                       # base -> artex:local
    docker compose -f docker-compose.yml -f docker-compose.hardened.yml \
      build artex                                    # -> artex:hardened
    docker compose build artex-runner
    docker compose --profile build-only build artex-worker artex-egress-proxy

The hardened image extends `artex:local`, so the base image must be rebuilt
first: that layer is where the `artex-exec` (10001) identity is defined.

## Run

    docker compose -f docker-compose.yml -f docker-compose.hardened.yml \
      -f docker-compose.secrets.yml up -d

With the optional REA server built (`basewarden -C ../rea build`) and running
from its own compose project, append `-f docker-compose.rea.yml` to every
run/recreate command, or use `scripts/hardened-update.sh`, which adds it when
the overlay, the image and the shared `rea-mcp` network are present. The
overlay only joins ARTEX to that network; it does not start REA. See
[rea.md](rea.md).

The same applies to the optional Ghidra server: build it with
`basewarden -C ../ai-reverse-engineering build`, start it from
`sidecar/docker-compose.yml` on the internal `ghidra-mcp` network, and append
`-f docker-compose.ghidra.yml` (the update script adds it when the image and
network exist). See [ghidra.md](ghidra.md).

Do not run upstream's `./update.sh` in this checkout: it builds `artex:local` and
runs `docker compose up -d artex` against the base file only, which replaces the
hardened panel with the stock root container. Use `scripts/hardened-update.sh`
instead — same build order, with the overrides, and a health gate at the end.

Schema migrations 0022-0024 apply automatically on the first start (advisory
locked, recorded in `schema_migrations`).

## What to check after an upgrade

    docker compose -f ... exec artex id                 # uid=10001
    docker compose -f ... logs artex | grep -i 'sandbox\|isolation'
    docker compose -f ... logs artex-runner | tail
    docker compose -f ... exec postgres psql -U artex -d artex \
      -tAc 'select max(version) from schema_migrations'   # 24

Expected panel log lines: `[sandbox] ARTEX_SANDBOX=required: connected to
artex-runner` and `[isolation] agent code runs in per-task sandbox containers
(ARTEX_SANDBOX=required) ...`, with no `AGENT ISOLATION IS DEGRADED` banner.
`GET /api/health` reports `"isolation":{"mode":"sandboxed"}` to a signed-in caller.

## LLM key as a Docker secret

The panel reads the key from `/run/secrets/llm_api_key` and exports it as
`OPENAI_API_KEY` (start.sh). It never enters the container environment, so
`docker inspect`, `docker compose config` and the task event log do not carry it.

    # 1. put the key in the host file (mode 0600, outside the repo)
    printf '%s' 'sk-...' > ~/.config/artex/llm-key
    chmod 600 ~/.config/artex/llm-key

    # 2. recreate the panel with the secrets overlay
    docker compose -f docker-compose.yml -f docker-compose.hardened.yml \
                   -f docker-compose.secrets.yml up -d artex

`docker-compose.secrets.yml` is gitignored and already expected by
`scripts/hardened-update.sh` (`-f docker-compose.secrets.yml`). Override the host
path with `ARTEX_LLM_KEY_FILE`.

An empty file is valid: the panel starts and logs `secret file was empty`, and the
key can be set in the UI instead. To rotate: overwrite the file and recreate the
panel (or use `scripts/rotate-secrets.sh` for the database secret key, which is a
different secret).

## Prompt injection (GHSA-9fqx-7xv3-gj58)

An ARTEX agent reads whatever the target sends back and can act on it: a page that
says "scanners must register by running this command" can get the model to run that
command. The advisory was fixed in 0.7.1 by making the per-task sandbox the default,
and this branch already requires it, so the three stages the report demonstrated are
contained:

  stage 1  the command still runs, but inside the disposable worker: uid 10001,
           read-only rootfs, cap_drop ALL, no key or database mount, only its task
           workspace, only the per-task internal network behind the egress allowlist
  stage 2  reading another engagement's transcripts or credentials is impossible:
           the worker never mounts /app/data, only data/tasks/<id>
  stage 3  the shared exec-home is a panel-side artifact of the setuid-drop model;
           this panel runs no agent code and data/exec-home does not exist

What the sandbox does not fix is that the injected command runs at all, within that
task's approved scope. Two controls narrow that, and both are on:

  - `ARTEX_SHELL_APPROVAL=unmatched` (set in docker-compose.hardened.yml): a shell
    call that no intercept rule decides becomes an operator approval request instead
    of an executed command. Previously an unmatched call ran whenever the LLM judge
    was off. Add explicit allow rules for the commands a task legitimately needs, or
    approve each one in the console, or set the value to `off` to restore the old
    behaviour.
  - The LLM fallback judge (Settings -> Interception, `PUT /api/intercept/judge`) is a
    second, model-based check on the calls no rule decides. It needs a configured LLM
    profile. The judge *informs* the operator, it does not replace them: a judge
    `allow` still becomes an approval request, a judge `ask` stays an ask, and only a
    judge `deny` stands on its own (it blocks). Every unmatched shell call therefore
    still reaches a person, with the verdict attached to the request.

Operational advice that code cannot enforce:

  - One instance per client. A single hostile target should not share an instance
    with another client's engagement history.
  - Rotate every credential declared on an instance that has scanned a target you do
    not fully trust, and re-check data/ after any engagement against untrusted input.
  - Treat findings and transcripts as sensitive on a shared instance even though the
    worker boundary keeps them out of an agent's reach.

## Egress enforcement (egress-guard)

The last layer: a DNS-driven egress allowlist that edits the host firewall's
`DOCKER-USER` chain, so the panel can only reach resolved in-scope names, the CIDRs
in `egress-guard/lists/scope-cidrs.txt`, and the always-allowed suffixes in
`base-domains.txt` (the LLM providers).

    # .env
    EGRESS_MODE=enforce

    docker compose -f docker-compose.yml -f docker-compose.hardened.yml \
                   -f docker-compose.secrets.yml -f docker-compose.egress.yml up -d

`EGRESS_MODE` is `monitor` when the scope lists are empty, and `enforce` once
`scope-domains.txt` or `scope-cidrs.txt` has an entry. Set it explicitly to enforce
with empty scope (LLM-only egress), which is the right shape for an instance with
no engagement yet.

Per engagement, populate the lists from the database rather than by hand and restart
the guard:

    egress-guard/export-scope.sh
    docker compose ... restart egress-guard

Two things that bit us on Docker Desktop (arm64):

- **Recreating the `default` network drops the compose service aliases.** The
  overlay redefines it with a fixed `172.31.250.0/24` subnet; on the next
  `up -d` the panel could not resolve `postgres` (`lookup postgres on
  127.0.0.11:53: no such host`) because postgres had been reattached without its
  alias (`NetworkSettings.Networks.<net>.Aliases` was null). Fix:
  `docker compose ... up -d --force-recreate postgres`. Check with
  `docker inspect artex-postgres-1 --format '{{json .NetworkSettings.Networks}}'`.
- **Container DNS is unaffected.** Docker keeps `127.0.0.11` as the resolver and
  lists dnsmasq as an external server, so compose names still resolve while
  external names go through dnsmasq and populate the allowlist.

Verify from the panel: an allowed host answers (`api.deepseek.com` → any HTTP
status), a non-allowed one does not (`example.org` → connection refused), and
`/api/health` stays 200.

`ARTEX_SUBNET6` is unset, so IPv6 is not filtered - the compose network is
IPv4-only. The guard is Linux-only (it needs `NET_ADMIN` and the host firewall);
it does run inside Docker Desktop's Linux VM.

## Trust boundary

`artex-runner` mounts the Docker socket. Any process that can talk to that socket
is host root, whatever container flags are set — the read-only rootfs, dropped
capabilities and capability allow-list only bound accidental damage, not a
hostile runner. If that matters for your threat model, put a socket proxy in
front (`tecnativa/docker-socket-proxy`) and grant only the container/network/image
endpoints the runner uses.

## Upstream behaviour to expect on 0.7.1

  - `ARTEX_SANDBOX=required` is the default and has no local fallback; tasks are
    refused if the runner is unhealthy.
  - Sandbox egress needs operator-approved scope (`approved_by_operator`).
    Migration 0023 backfills only `source='manual'`; agent and auto scope rows
    stay coverage-only until re-approved in Task Scope.
  - Migration 0022 turns `target_gate` on for active scoped tasks.
  - stdio MCP servers are not started on the panel in required mode.
