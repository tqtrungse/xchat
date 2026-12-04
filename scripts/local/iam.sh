#!/usr/bin/env bash

# Runs IAM locally. With -env=local, IAM reads .local.env from its working
# directory (services/iam/cmd), and an environment variable overrides a value of
# that file.
#
# The script prepares the local files that IAM needs:
#   - a self-signed certificate for localhost;
#   - an Ed25519 key to sign tickets and a password pepper in the local AWS
#     Secrets Manager (moto, see deploy/local-docker-compose.yaml), if the
#     secrets do not exist;
#   - a FAKE descriptor of the hub, if the config has no descriptor file.
#
# IAM reads each secret from AWS Secrets Manager. The script removes the AWS
# settings of the user, and points the AWS CLI and the AWS SDK of IAM to the
# local endpoint with fake credentials.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
SERVICE_DIR="$ROOT_DIR/services/iam"
LOCAL_DIR="$SERVICE_DIR/cmd"

CONFIG_FILE="$LOCAL_DIR/.local.env"
CERT_FILE="$LOCAL_DIR/.local.crt"
KEY_FILE="$LOCAL_DIR/.local.key"
# The default path of the fake hub descriptor. The script writes only this file.
LOCAL_DESCRIPTOR_FILE="$LOCAL_DIR/.local.hub-descriptor.json"
TEMPLATE_FILE="$SERVICE_DIR/cmd/.template.env"

# The local AWS Secrets Manager of deploy/local-docker-compose.yaml, and the
# default names of the secrets that hold the key rings.
LOCAL_SECRETS_ENDPOINT="http://127.0.0.1:4566"
LOCAL_TICKET_SIGNING_SECRET_ID="xchat/iam/local/ticket-signing-keys"
LOCAL_PASSWORD_PEPPER_SECRET_ID="xchat/iam/local/password-peppers"

# The values of the fake hub descriptor. They must match hub.Descriptor.Validate.
HUB_LOCAL_ADDRESS="localhost:2009"
HUB_LOCAL_AUDIENCE="xchat-hub-local"
HUB_LOCAL_KEY_ID=1
HUB_LOCAL_PROTOCOL="Noise_NK_25519_ChaChaPoly_SHA256"
HUB_LOCAL_VERSION=1

TEMP_FILE=""
cleanup() {
  if [[ -n "$TEMP_FILE" ]]; then
    rm -f -- "$TEMP_FILE"
  fi
}
trap cleanup EXIT

if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "Missing local IAM config: $CONFIG_FILE" >&2
  echo "Initialize it with:" >&2
  echo "  cp \"$TEMPLATE_FILE\" \"$CONFIG_FILE\"" >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required to prepare the local IAM files" >&2
  exit 1
fi

# Read KEY from the config file. The last assignment wins. The function removes
# CR and the quotes around the value.
get_config() {
  local key="$1" value
  value="$(grep -E "^$key=" "$CONFIG_FILE" | tail -n 1 | cut -d= -f2- | tr -d '\r' || true)"
  value="${value#\"}"
  value="${value%\"}"
  printf '%s' "$value"
}

# Set KEY="value" in the config file. The function replaces the existing line,
# and keeps CRLF if the line uses it. If the key is absent, it appends the line.
# The value goes through the environment, so awk does not read escape sequences.
set_config() {
  local key="$1" value="$2"
  TEMP_FILE="$(mktemp "$CONFIG_FILE.XXXXXX")"
  if grep -qE "^$key=" "$CONFIG_FILE"; then
    SET_KEY="$key" SET_VALUE="$value" awk '
      index($0, ENVIRON["SET_KEY"] "=") == 1 {
        print ENVIRON["SET_KEY"] "=\"" ENVIRON["SET_VALUE"] "\"" (($0 ~ /\r$/) ? "\r" : "")
        next
      }
      { print }
    ' "$CONFIG_FILE" > "$TEMP_FILE"
  else
    cat -- "$CONFIG_FILE" > "$TEMP_FILE"
    [[ -z "$(tail -c 1 -- "$CONFIG_FILE")" ]] || echo >> "$TEMP_FILE"
    printf '%s="%s"\n' "$key" "$value" >> "$TEMP_FILE"
  fi
  # mktemp creates the file with mode 600, and the config can hold a private key.
  mv -f -- "$TEMP_FILE" "$CONFIG_FILE"
  TEMP_FILE=""
}

# Remove each KEY= line from the config file. The function keeps the other lines.
delete_config() {
  local key="$1"
  TEMP_FILE="$(mktemp "$CONFIG_FILE.XXXXXX")"
  DELETE_KEY="$key" awk 'index($0, ENVIRON["DELETE_KEY"] "=") != 1' "$CONFIG_FILE" > "$TEMP_FILE"
  mv -f -- "$TEMP_FILE" "$CONFIG_FILE"
  TEMP_FILE=""
}

if ! command -v aws >/dev/null 2>&1; then
  echo "The AWS CLI is required to prepare the local secret store" >&2
  exit 1
fi

# Use the local secret store and fake credentials only. Remove each AWS_*
# variable, and do not read the shared AWS files. A profile, including the
# default profile, can set ignore_configured_endpoint_urls. The AWS CLI and the
# AWS SDK of IAM then ignore the local endpoint, and send each request to AWS.
# AWS rejects the fake credentials, but the request still leaves the machine.
for name in $(compgen -e | grep '^AWS_' || true); do
  unset "$name"
done
export AWS_CONFIG_FILE=/dev/null
export AWS_SHARED_CREDENTIALS_FILE=/dev/null
export AWS_REGION="us-east-1"
export AWS_ACCESS_KEY_ID="local"
export AWS_SECRET_ACCESS_KEY="local"
export AWS_ENDPOINT_URL_SECRETS_MANAGER="$LOCAL_SECRETS_ENDPOINT"
# Do not look for an EC2 instance role or region at 169.254.169.254.
export AWS_EC2_METADATA_DISABLED=true

if ! aws secretsmanager list-secrets --max-results 1 >/dev/null 2>&1; then
  echo "The local secret store at $LOCAL_SECRETS_ENDPOINT does not answer." >&2
  echo "Start it with: task infra:up" >&2
  exit 1
fi

# Create the secret SECRET_ID in the local secret store, if it does not exist.
# moto keeps the secrets in memory, so a restart of the container loses them.
# The function uses VALUE, or the output of GENERATOR for an empty VALUE. The
# value goes through stdin, so it does not appear in the process list.
ensure_local_secret() {
  local secret_id="$1" value="$2" generator="$3"
  if aws secretsmanager describe-secret --secret-id "$secret_id" >/dev/null 2>&1; then
    return
  fi
  if [[ -z "$value" ]]; then
    value="$("$generator")"
  fi
  printf '%s' "$value" |
    aws secretsmanager create-secret \
      --name "$secret_id" \
      --secret-string file:///dev/stdin >/dev/null
  echo "Created the secret $secret_id in $LOCAL_SECRETS_ENDPOINT" >&2
}

# Remove the old KEY from the config file. IAM does not read a key from the
# config, so the file must not hold one.
remove_old_config_key() {
  local key="$1"
  if grep -qE "^$key=" "$CONFIG_FILE"; then
    delete_config "$key"
    echo "Removed $key from $CONFIG_FILE" >&2
  fi
}

# Print a new key ring with one Ed25519 seed of version 1. The last 32 bytes of
# the PKCS#8 DER form are the seed. The pipe keeps the private key out of the
# file system.
new_ticket_signing_keys() {
  printf '1:%s' "$(
    openssl genpkey -algorithm ED25519 |
      openssl pkey -outform DER |
      tail -c 32 |
      openssl base64 -A
  )"
}

# Print a new key ring with one password pepper of version 1 and 32 random
# bytes.
new_password_peppers() {
  printf '1:%s' "$(openssl rand -base64 32 | tr -d '\n')"
}

# IAM signs each ticket with an Ed25519 seed. The key ring holds version:seed
# pairs. An older config holds the key in TICKET_SIGNING_KEYS, or a single seed
# in TICKET_SIGNING_PRIVATE_KEY. If the secret does not exist, the script moves
# that key to the secret store, so that the key stays stable. It ignores an empty
# value or a placeholder.
TICKET_SIGNING_KEYS="$(get_config TICKET_SIGNING_KEYS)"
if [[ -z "$TICKET_SIGNING_KEYS" ]]; then
  TICKET_SIGNING_PRIVATE_KEY="$(get_config TICKET_SIGNING_PRIVATE_KEY)"
  if [[ -n "$TICKET_SIGNING_PRIVATE_KEY" ]]; then
    TICKET_SIGNING_KEYS="1:$TICKET_SIGNING_PRIVATE_KEY"
  fi
  unset TICKET_SIGNING_PRIVATE_KEY
fi
if [[ "$TICKET_SIGNING_KEYS" == *"<"* ]]; then
  TICKET_SIGNING_KEYS=""
fi

TICKET_SIGNING_SECRET_ID="$(get_config TICKET_SIGNING_SECRET_ID)"
if [[ -z "$TICKET_SIGNING_SECRET_ID" ]]; then
  TICKET_SIGNING_SECRET_ID="$LOCAL_TICKET_SIGNING_SECRET_ID"
  set_config TICKET_SIGNING_SECRET_ID "$TICKET_SIGNING_SECRET_ID"
fi

ensure_local_secret "$TICKET_SIGNING_SECRET_ID" "$TICKET_SIGNING_KEYS" new_ticket_signing_keys
unset TICKET_SIGNING_KEYS
remove_old_config_key TICKET_SIGNING_KEYS
remove_old_config_key TICKET_SIGNING_PRIVATE_KEY

if [[ -z "$(get_config TICKET_SIGNING_KEY_ID)" ]]; then
  set_config TICKET_SIGNING_KEY_ID 1
fi

# IAM hashes each password credential with a keyed hash. The key ring holds
# version:pepper pairs. An older config holds the key ring in
# PASSWORD_PEPPER_KEYS. If the secret does not exist, the script moves that key
# ring to the secret store. A new pepper makes each stored password hash of the
# local database useless, because IAM cannot verify it.
PASSWORD_PEPPER_KEYS="$(get_config PASSWORD_PEPPER_KEYS)"
if [[ "$PASSWORD_PEPPER_KEYS" == *"<"* ]]; then
  PASSWORD_PEPPER_KEYS=""
fi

PASSWORD_PEPPER_SECRET_ID="$(get_config PASSWORD_PEPPER_SECRET_ID)"
if [[ -z "$PASSWORD_PEPPER_SECRET_ID" ]]; then
  PASSWORD_PEPPER_SECRET_ID="$LOCAL_PASSWORD_PEPPER_SECRET_ID"
  set_config PASSWORD_PEPPER_SECRET_ID "$PASSWORD_PEPPER_SECRET_ID"
fi

ensure_local_secret "$PASSWORD_PEPPER_SECRET_ID" "$PASSWORD_PEPPER_KEYS" new_password_peppers
unset PASSWORD_PEPPER_KEYS
remove_old_config_key PASSWORD_PEPPER_KEYS

if [[ -z "$(get_config PASSWORD_PEPPER_CURRENT)" ]]; then
  set_config PASSWORD_PEPPER_CURRENT 1
fi

# The hub is not part of this repository yet. For a local run, the script makes
# a descriptor with a random X25519 public key. Nobody holds the private key, so
# no hub can accept a ticket for this descriptor. IAM only needs a valid file.
# The script never replaces a file at another path that the config sets.
DESCRIPTOR_FILE="$(get_config HUB_NOISE_DESCRIPTOR_FILE)"
if [[ -z "$DESCRIPTOR_FILE" ]]; then
  DESCRIPTOR_FILE="$LOCAL_DESCRIPTOR_FILE"
  set_config HUB_NOISE_DESCRIPTOR_FILE "$DESCRIPTOR_FILE"
fi

if [[ ! -s "$DESCRIPTOR_FILE" ]]; then
  if [[ "$DESCRIPTOR_FILE" != "$LOCAL_DESCRIPTOR_FILE" ]]; then
    echo "Missing hub descriptor: $DESCRIPTOR_FILE" >&2
    echo "Provision the file, or clear HUB_NOISE_DESCRIPTOR_FILE in $CONFIG_FILE" >&2
    echo "so that the script makes a fake descriptor for the local run." >&2
    exit 1
  fi

  HUB_LOCAL_PUBLIC_KEY="$(
    openssl genpkey -algorithm X25519 |
      openssl pkey -pubout -outform DER |
      tail -c 32 |
      openssl base64 -A
  )"
  (
    umask 077
    printf '{\n  "address": "%s",\n  "audience": "%s",\n  "key_id": %s,\n  "public_key": "%s",\n  "protocol": "%s",\n  "version": %s\n}\n' \
      "$HUB_LOCAL_ADDRESS" \
      "$HUB_LOCAL_AUDIENCE" \
      "$HUB_LOCAL_KEY_ID" \
      "$HUB_LOCAL_PUBLIC_KEY" \
      "$HUB_LOCAL_PROTOCOL" \
      "$HUB_LOCAL_VERSION" > "$DESCRIPTOR_FILE"
  )
  echo "Generated a FAKE hub descriptor for local use: $DESCRIPTOR_FILE" >&2
fi

# IAM serves only HTTPS. Create a self-signed certificate for localhost once.
if [[ ! -s "$CERT_FILE" || ! -s "$KEY_FILE" ]]; then
  (
    umask 077
    openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 365 \
      -keyout "$KEY_FILE" \
      -out "$CERT_FILE" \
      -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
  )
  echo "Generated a self-signed certificate: $CERT_FILE" >&2
fi

export HTTP_SERVER_CERT_FILE="$CERT_FILE"
export HTTP_SERVER_KEY_FILE="$KEY_FILE"

# The config loader looks for .local.env in the working directory. The script
# runs IAM from the cmd directory, where the main package and .local.env are.
cd "$LOCAL_DIR"
exec go run . -env=local
