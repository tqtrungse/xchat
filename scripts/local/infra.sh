#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"

COMPOSE_FILE="$ROOT_DIR/deploy/local-docker-compose.yaml"
AUTH_ENV_FILE="$ROOT_DIR/deploy/auth/local/.env"
MYSQL_ENV_FILE="$ROOT_DIR/deploy/mysql/local/.env"

if [[ ! -f "$COMPOSE_FILE" ]]; then
  echo "Missing docker compose file: $COMPOSE_FILE" >&2
  exit 1
fi

if [[ ! -f "$AUTH_ENV_FILE" ]]; then
  echo "Missing auth local environment file: $AUTH_ENV_FILE" >&2
  exit 1
fi

if [[ ! -f "$MYSQL_ENV_FILE" ]]; then
  echo "Missing MySQL local environment file: $MYSQL_ENV_FILE" >&2
  exit 1
fi

# build_token_id_mapper makes the provider JAR of the Keycloak token ID mapper.
# Keycloak loads a script mapper only from a JAR. The script builds the JAR at
# each run, so the JAR follows each change of the sources. A JAR is a zip file,
# so zip is sufficient. jar of a JDK is the alternative.
build_token_id_mapper() {
  local source_dir="$ROOT_DIR/deploy/auth/local/token-id-mapper"
  local jar_file="$ROOT_DIR/deploy/auth/local/providers/token-id-mapper.jar"

  mkdir -p "$(dirname -- "$jar_file")"
  rm -f -- "$jar_file"
  if command -v zip >/dev/null 2>&1; then
    (cd -- "$source_dir" && zip -q -X -r "$jar_file" META-INF token-id.js)
  elif command -v jar >/dev/null 2>&1; then
    jar --create --file "$jar_file" -C "$source_dir" META-INF -C "$source_dir" token-id.js
  else
    echo "zip or jar is required to build $jar_file" >&2
    exit 1
  fi
}

build_token_id_mapper

if [[ $# -eq 0 ]]; then
  set -- up -d
fi

exec docker compose \
  --env-file "$AUTH_ENV_FILE" \
  --env-file "$MYSQL_ENV_FILE" \
  -f "$COMPOSE_FILE" \
  "$@"
