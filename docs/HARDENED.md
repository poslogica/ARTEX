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
