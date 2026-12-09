#!/usr/bin/env sh
# Linux-only server tests. They need capabilities macOS cannot provide: a second
# loopback address (127.0.0.2) for the out-of-scope checks, Linux process-session
# and double-fork semantics for the kill switch, and a byte-transparent
# filesystem for non-UTF-8 archive member names. The tests skip themselves on
# darwin; this runs them where they belong.
set -eu
cd "$(dirname "$0")/.."
exec docker run --rm --init -v "$PWD":/src -w /src golang:1.27 \
  go test ./server/ -run 'TestSandboxHTTP|TestNativeHTTP|TestEnginePause|TestTaskArchive'
