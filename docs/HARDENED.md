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

`ARTEX_ALLOW_UNISOLATED=1` is required because the startup isolation self-test
keys off "is this process root" (`server/isolation_unix.go`). Real isolation
comes from the worker container, not from a setuid drop inside the panel.

## One-time host setup

    # ./data and ./keys must be owned by the panel uid
    chown -R 10001:10001 data keys
    chmod 0700 keys

    # runner token (compose refuses to start without it)
    grep -q '^ARTEX_RUNNER_TOKEN=.' .env || \
      printf 'ARTEX_RUNNER_TOKEN=%s\n' \
        "$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24)" >> .env

If sudo is not available interactively, the chown can be done through the
Docker daemon:

    docker run --rm --user 0:0 -v "$PWD/data:/d" -v "$PWD/keys:/k" \
      --entrypoint sh artex:local -c 'chown -R 10001:10001 /d /k && chmod 0700 /k'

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

Schema migrations 0022-0024 apply automatically on the first start (advisory
locked, recorded in `schema_migrations`).

## What to check after an upgrade

    docker compose -f ... exec artex id                 # uid=10001
    docker compose -f ... logs artex | grep -i 'sandbox\|isolation'
    docker compose -f ... logs artex-runner | tail
    docker compose -f ... exec postgres psql -U artex -d artex \
      -tAc 'select max(version) from schema_migrations'   # 24

Expected panel log lines: `[sandbox] ARTEX_SANDBOX=required: connected to
artex-runner` and `[isolation] ARTEX_ALLOW_UNISOLATED=1 ... is set`.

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
