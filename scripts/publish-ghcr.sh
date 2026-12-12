#!/usr/bin/env bash
# publish-ghcr.sh — push the locally built ARTEX stack to GitHub Container
# Registry, from the images this machine already built and runs.
#
# Build first, then publish exactly what you built:
#
#   basewarden -C ../artex build
#   (cd ../rea && basewarden build)                       # only for --with-deps
#   scripts/publish-ghcr.sh --dry-run                     # print tags and pushes
#   scripts/publish-ghcr.sh                               # publish what runs
#   scripts/publish-ghcr.sh --with-deps --manifest stack.json
#
# Authentication: pushing needs the write:packages scope. A plain
# `gh auth login` token does not have it, so grant it once, then log in:
#
#   gh auth refresh -h github.com -s write:packages
#   gh auth token | docker login ghcr.io -u <owner> --password-stdin
#
# The whole set is published under ONE tag: the ARTEX tag names the tested
# stack, so a consumer pins one string for the panel, its sandbox images and
# (with --with-deps) the MCP servers it talks to. The dependency images are
# built by their own projects (rea, ai-reverse-engineering, nuclei) and keep
# their own commits; their io.basewarden.* labels record which, and the
# manifest written by --manifest records every digest.
#
# Single platform only: whatever the local engine built (on Apple silicon that
# is linux/arm64). A host of another architecture cannot run these images; the
# release workflow's buildx job is the multi-arch path.
#
# A brand-new GHCR package starts private, so the final anonymous-pull check
# fails until the package visibility is set to Public. That check is deliberate:
# it is what makes the tag usable from a machine with no GHCR login.
set -euo pipefail

usage() {
  cat <<'USAGE'
usage: scripts/publish-ghcr.sh [options]

  --owner <name>     registry namespace (default: poslogica)
  --tag <tag>        tag to publish under (default: derived from the panel)
  --with-deps        also publish the MCP servers ARTEX calls into: rea,
                     ghidra-rest, nuclei-slim, nuclei-mcp, nuclei-templates
  --all              also publish the optional ARTEX services (egress-guard,
                     mcp-recorder, mcp-nuclei)
  --also-latest      additionally push every image as :latest
  --manifest <path>  write the published set (repos, tags, digests, commits)
                     as JSON; useful as the record of what one tag contains
  --dry-run          print the docker tag/push commands, change nothing
  -h, --help         this text

The default tag is the panel image's git description plus its basewarden patch
week, e.g. v0.7.1-782-g72f3df5a-bw.2026-12-10T103032. Images basewarden did not
need to rebuild keep their older commit, which is reported but not fatal.
USAGE
}

owner=poslogica
tag=""
also_latest=0
all_images=0
with_deps=0
manifest=""
dry_run=0

while [ $# -gt 0 ]; do
  case $1 in
    --owner) [ $# -ge 2 ] || { echo "--owner needs a value" >&2; exit 2; }; owner=$2; shift 2 ;;
    --tag) [ $# -ge 2 ] || { echo "--tag needs a value" >&2; exit 2; }; tag=$2; shift 2 ;;
    --manifest) [ $# -ge 2 ] || { echo "--manifest needs a path" >&2; exit 2; }; manifest=$2; shift 2 ;;
    --also-latest) also_latest=1; shift ;;
    --all) all_images=1; shift ;;
    --with-deps) with_deps=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

owner=$(printf '%s' "$owner" | tr '[:upper:]' '[:lower:]')
case $owner in
  ""|*/*) echo "invalid --owner: '$owner'" >&2; exit 2 ;;
esac

# Local work tag -> GHCR repository name. The panel is `artex` (not
# `artex-panel`) so it matches upstream's published name.
remote_name() {
  case $1 in
    artex:basewarden-hardened) echo artex ;;
    artex-runner:basewarden) echo artex-runner ;;
    artex-worker:basewarden) echo artex-worker ;;
    artex-egress-proxy:basewarden) echo artex-egress-proxy ;;
    artex-egress-guard:basewarden) echo artex-egress-guard ;;
    artex-mcp-recorder:basewarden) echo artex-mcp-recorder ;;
    artex-mcp-nuclei:basewarden) echo artex-mcp-nuclei ;;
    rea:basewarden) echo rea ;;
    basewarden-ghidra-rest:basewarden) echo ghidra-rest ;;
    nuclei-slim:basewarden) echo nuclei-slim ;;
    nuclei-mcp:basewarden) echo nuclei-mcp ;;
    nuclei-templates:basewarden) echo nuclei-templates ;;
    *) echo "no GHCR name for $1" >&2; return 1 ;;
  esac
}

# Where an image is built, for the "it is missing" hint. Keyed on the local
# image name, because a missing image has no labels to read.
build_hint() {
  case $1 in
    rea:basewarden) echo "../rea && basewarden build" ;;
    basewarden-ghidra-rest:basewarden) echo "../ai-reverse-engineering && basewarden build" ;;
    nuclei-slim:basewarden|nuclei-mcp:basewarden|nuclei-templates:basewarden) echo "../nuclei && basewarden build" ;;
    *) echo ". && basewarden build" ;;
  esac
}

stack=(
  artex:basewarden-hardened
  artex-runner:basewarden
  artex-worker:basewarden
  artex-egress-proxy:basewarden
)
if [ "$all_images" -eq 1 ]; then
  stack+=(
    artex-egress-guard:basewarden
    artex-mcp-recorder:basewarden
    artex-mcp-nuclei:basewarden
  )
fi

# The MCP servers ARTEX calls into. Built and tagged by their own projects;
# publishing them alongside ARTEX is what lets a fresh machine run the same
# stack the panel and runner were tested against.
deps=(
  rea:basewarden
  basewarden-ghidra-rest:basewarden
  nuclei-slim:basewarden
  nuclei-mcp:basewarden
  nuclei-templates:basewarden
)

images=("${stack[@]}")
if [ "$with_deps" -eq 1 ]; then
  images+=("${deps[@]}")
fi

label() { # label <image> <key>
  docker image inspect "$1" --format "{{ index .Config.Labels \"$2\" }}" 2>/dev/null || true
}

panel=${stack[0]}
panel_commit=$(label "$panel" io.basewarden.commit)
panel_week=$(label "$panel" io.basewarden.patch-week)

if [ -z "$tag" ]; then
  if [ -z "$panel_commit" ]; then
    echo "error: $panel has no io.basewarden.commit label (not built by basewarden?)" >&2
    echo "       pass --tag <tag> explicitly" >&2
    exit 1
  fi
  head=$(git rev-parse HEAD 2>/dev/null || true)
  if [ -n "$head" ] && [ "$head" = "$panel_commit" ]; then
    tag=$(git describe --tags --always --dirty)
  else
    echo "note: $panel was built from ${panel_commit:0:12}, not from HEAD; tagging by source commit" >&2
    tag="local-${panel_commit:0:12}"
  fi
  # Patch week keeps the tag immutable across rebuilds of the same commit.
  if [ -n "$panel_week" ]; then
    tag="${tag}-bw.$(printf '%s' "$panel_week" | tr ':' '.')"
  fi
fi

case $tag in
  ""|*[!A-Za-z0-9_.-]*) echo "invalid tag: '$tag' (allowed: A-Za-z0-9_.-)" >&2; exit 2 ;;
esac

registry=ghcr.io
printf 'publishing tag: %s\n' "$tag"
printf 'registry:       %s/%s\n\n' "$registry" "$owner"

# Preflight: every requested image must exist before anything is pushed, or a
# deployment would come up with a partial stack.
missing=()
for image in "${images[@]}"; do
  docker image inspect "$image" >/dev/null 2>&1 || missing+=("$image")
done
if [ ${#missing[@]} -gt 0 ]; then
  echo "error: these images are not in the local engine:" >&2
  for image in "${missing[@]}"; do
    echo "  $image   (build: cd $(build_hint "$image"))" >&2
  done
  exit 1
fi

refs=()
for image in "${images[@]}"; do
  name=$(remote_name "$image")
  ref="$registry/$owner/$name:$tag"
  project=$(label "$image" io.basewarden.project)
  commit=$(label "$image" io.basewarden.commit)
  arch=$(docker image inspect "$image" --format '{{ .Os }}/{{ .Architecture }}')
  note=""
  if [ -n "$project" ] && [ "$project" != "artex" ]; then
    note="  (dependency, built by $project at ${commit:0:12})"
  elif [ -n "$commit" ] && [ -n "$panel_commit" ] && [ "$commit" != "$panel_commit" ]; then
    note="  (built from ${commit:0:12}, unchanged since; basewarden kept that build)"
  fi
  printf '  %-34s -> %s  [%s]%s\n' "$image" "$ref" "$arch" "$note"
  refs+=("$image $ref")
done

digests=()
if [ "$dry_run" -eq 1 ]; then
  printf '\n'
  for pair in "${refs[@]}"; do
    read -r image ref <<<"$pair"
    printf 'docker tag %s %s\n' "$image" "$ref"
    printf 'docker push %s\n' "$ref"
    if [ "$also_latest" -eq 1 ]; then
      latest="${ref%:*}:latest"
      printf 'docker tag %s %s\n' "$image" "$latest"
      printf 'docker push %s\n' "$latest"
    fi
  done
  exit 0
fi

printf '\n'
for pair in "${refs[@]}"; do
  read -r image ref <<<"$pair"
  docker tag "$image" "$ref"
  if ! push_out=$(docker push "$ref" 2>&1); then
    printf '%s\n' "$push_out" >&2
    case $push_out in
      *denied*|*unauthorized*|*insufficient_scope*)
        cat >&2 <<EOF

push was refused by the registry. The token needs the write:packages scope:

  gh auth refresh -h github.com -s write:packages
  gh auth token | docker login ghcr.io -u $owner --password-stdin

and the repository must be allowed to write the package (the first push from a
personal account creates it; actions need it connected to the repo).

If the scope was granted after a docker login, re-run the login: docker keeps
the token it was given, so the stored credential still lacks the new scope.
EOF
        ;;
    esac
    exit 1
  fi
  digest=$(printf '%s\n' "$push_out" | sed -n 's/^digest: sha256:/sha256:/p' | tail -1)
  digests+=("$pair ${digest:-unknown}")
  printf 'pushed %s\n' "$ref"
  if [ "$also_latest" -eq 1 ]; then
    latest="${ref%:*}:latest"
    docker tag "$image" "$latest"
    docker push "$latest" >/dev/null
    printf 'pushed %s\n' "$latest"
  fi
done

# Verify the way a consumer sees it: no login, no local credentials. A new
# package is private until its visibility is changed, which this check catches.
failed=0
for pair in "${refs[@]}"; do
  read -r _image ref <<<"$pair"
  cfg=$(mktemp -d)
  ok=0
  for attempt in 1 2 3; do
    if DOCKER_CONFIG="$cfg" docker manifest inspect "$ref" >/dev/null 2>&1; then
      ok=1
      break
    fi
    sleep 5
  done
  rm -rf "$cfg"
  if [ "$ok" -eq 1 ]; then
    printf 'anonymous pull OK: %s\n' "$ref"
  else
    printf 'anonymous pull DENIED: %s\n' "$ref" >&2
    failed=1
  fi
done

if [ -n "$manifest" ]; then
  {
    printf '{\n  "tag": "%s",\n  "registry": "%s/%s",\n  "images": [\n' "$tag" "$registry" "$owner"
    first=1
    for entry in "${digests[@]}"; do
      read -r image ref digest <<<"$entry"
      project=$(label "$image" io.basewarden.project)
      commit=$(label "$image" io.basewarden.commit)
      week=$(label "$image" io.basewarden.patch-week)
      arch=$(docker image inspect "$image" --format '{{ .Os }}/{{ .Architecture }}')
      [ "$first" -eq 1 ] || printf ',\n'
      first=0
      printf '    {"local": "%s", "repository": "%s", "tag": "%s", "digest": "%s", "platform": "%s", "project": "%s", "commit": "%s", "patch_week": "%s"}' \
        "$image" "${ref%:*}" "${ref##*:}" "$digest" "$arch" "${project:-}" "${commit:-}" "${week:-}"
    done
    printf '\n  ]\n}\n'
  } >"$manifest"
  printf 'manifest written: %s\n' "$manifest"
fi

if [ "$failed" -eq 1 ]; then
  cat >&2 <<EOF

The push worked but a machine without GHCR credentials cannot pull a package.
Set each package visibility to Public:
  https://github.com/users/$owner/packages/container/artex/settings
(one settings page per package; connect it to the repository there as well)
EOF
  exit 1
fi

cat <<EOF

Published. Consume it by pulling and re-tagging to the local work tags, so the
existing compose files need no edit:

  docker pull $registry/$owner/artex:$tag
  docker tag  $registry/$owner/artex:$tag artex:basewarden-hardened
  # likewise artex-runner, artex-worker and artex-egress-proxy;
  # with --with-deps also rea, ghidra-rest, nuclei-slim, nuclei-mcp and
  # nuclei-templates into rea:basewarden, basewarden-ghidra-rest:basewarden, ...
EOF
