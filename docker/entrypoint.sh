#!/bin/sh
# Runs the PostgreSQL build of the server when DATABASE_URL points at PostgreSQL,
# otherwise the SQLite build. Extra arguments are passed to the server.
set -eu

case "${DATABASE_URL:-}" in
  postgres://*|postgresql://*) exec /app/monica-cloud-postgres "$@" ;;
  *) exec /app/monica-cloud-sqlite "$@" ;;
esac
