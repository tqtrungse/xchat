#!/usr/bin/env bash

# Runs the load test of POST /api/device/ticket. See README.md.
#
# Usage:
#   run.sh up             build the images, start the stack, migrate the schema
#   run.sh seed           write the users, the devices, and the vegeta targets
#   run.sh smoke          check the setup on a new IAM process
#   run.sh scenario A|B|C|D|E|F|G
#   run.sh down           stop the stack, and keep the database
#   run.sh clean          stop the stack, and remove the database and .data
#
# Scenarios:
#   A  keep-alive,          RSA-2048 certificate,   8 database connections
#   D  keep-alive,          RSA-2048 certificate,  32 database connections
#   B  new TLS connection,  RSA-2048 certificate,  32 database connections
#   C  new TLS connection,  ECDSA P-256 certificate, 32 database connections
#   E  keep-alive,          ECDSA P-256 certificate, 32 database connections
#      (D with the certificate of C: it shows the cost of the reconnections
#      that vegeta makes when the latency increases)
#   F  keep-alive,          no TLS,                  32 database connections
#   G  new TCP connection,  no TLS,                  32 database connections
#      (F and G show IAM behind a load balancer that ends TLS: IAM serves
#      HTTP when it has no certificate.)
#
# Environment:
#   LOADTEST_USERS        number of users and targets (default 150000)
#   LOADTEST_RATES        target rates of the steps (default "1000 2000 5000 10000 20000 30000 40000")
#   LOADTEST_DURATION     duration of one step (default 45s)
#   LOADTEST_POOL         database connections of IAM; replaces the value of the scenario
#   LOADTEST_INTERPOLATE  SQL_DATABASE_INTERPOLATE_PARAMS of IAM (default true)

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="$SCRIPT_DIR/.data"
COMPOSE=(docker compose -f "$SCRIPT_DIR/compose.yaml")

USERS="${LOADTEST_USERS:-150000}"
read -r -a RATES <<< "${LOADTEST_RATES:-1000 2000 5000 10000 20000 30000 40000}"
DURATION="${LOADTEST_DURATION:-45s}"
INTERPOLATE="${LOADTEST_INTERPOLATE:-true}"
REST_SECONDS=15
# A step with less success shows that IAM is past its limit. The next steps
# only add load, so the scenario stops.
MIN_SUCCESS=0.95
# The CPU limit of the tools service in compose.yaml.
VEGETA_CPUS=4

# start_iam sets these values for the IAM process that it starts.
IAM_SCHEME=https
TARGETS_FILE=targets.json

loadtest_tool() {
  GOWORK=off go -C "$SCRIPT_DIR" run . "$@"
}

# Recreate IAM with the certificate kind and the pool size of a scenario. A new
# process also starts each scenario with an empty limiter table. The cert kind
# "none" starts IAM without TLS files, so IAM serves HTTP.
start_iam() {
  local cert="$1" db_conns="$2" cert_file="" key_file=""
  if [[ "$cert" == none ]]; then
    IAM_SCHEME=http
    TARGETS_FILE=targets-plaintext.json
    if [[ ! "$DATA_DIR/$TARGETS_FILE" -nt "$DATA_DIR/targets.json" ]]; then
      sed 's#"url":"https://iam:2008/#"url":"http://iam:2008/#' \
        "$DATA_DIR/targets.json" > "$DATA_DIR/$TARGETS_FILE"
    fi
  else
    IAM_SCHEME=https
    TARGETS_FILE=targets.json
    cert_file="/data/tls-$cert.crt"
    key_file="/data/tls-$cert.key"
  fi
  LOADTEST_CERT_FILE="$cert_file" LOADTEST_KEY_FILE="$key_file" \
    LOADTEST_DB_CONNS="$db_conns" LOADTEST_INTERPOLATE="$INTERPOLATE" \
    "${COMPOSE[@]}" up -d --force-recreate --no-deps iam issuer
  wait_ready
}

wait_ready() {
  echo "Waiting for IAM to be ready..." >&2
  "${COMPOSE[@]}" run --rm -T tools sh -c "
    for attempt in \$(seq 1 90); do
      curl -fsk -o /dev/null $IAM_SCHEME://iam:2008/readyz && exit 0
      sleep 1
    done
    echo 'IAM is not ready after 90s' >&2
    exit 1"
}

mysql_questions() {
  "${COMPOSE[@]}" exec -T mysql \
    mysql -uroot -ploadtest-root -N -s -e "SHOW GLOBAL STATUS LIKE 'Questions'" 2>/dev/null |
    awk '{ print $2 }'
}

# attack runs one step in the vegeta container and prints the JSON report of
# all requests. Only the small JSON reports leave the container. With a fourth
# argument, a path under DATA_DIR, attack also writes there the report of the
# 2xx responses. The raw results stay in the container until the step ends, so
# that the second report does not use CPU during the attack.
attack() {
  local rate="$1" duration="$2" keepalive="$3" success_report="${4:-}"
  local split_report=""
  if [[ -n "$success_report" ]]; then
    split_report="vegeta encode -to json < /tmp/results.bin |
      grep '\"code\":2[0-9][0-9],' |
      vegeta report -type=json > '/data/$success_report'"
  fi
  "${COMPOSE[@]}" run --rm -T --name loadtest-vegeta tools sh -c "
    vegeta attack -format=json -targets=/data/$TARGETS_FILE \
      -rate=$rate -duration=$duration -keepalive=$keepalive \
      -http2=false -insecure -timeout=10s -max-body=0 |
    tee /tmp/results.bin |
    vegeta report -type=json
    $split_report"
}

cmd_up() {
  loadtest_tool keygen -data "$DATA_DIR"
  "${COMPOSE[@]}" --profile tools build
  "${COMPOSE[@]}" up -d --wait mysql secrets
  "${COMPOSE[@]}" run --rm -T tools loadtest secrets -endpoint http://secrets:5000
  "${COMPOSE[@]}" run --rm -T dbmigrator
  start_iam rsa 8
}

cmd_seed() {
  loadtest_tool seed -data "$DATA_DIR" -users "$USERS"
  "${COMPOSE[@]}" exec -T mysql mysql -uxchat -ploadtest xchat_loadtest < "$DATA_DIR/seed.sql"
  "${COMPOSE[@]}" exec -T mysql mysql -uxchat -ploadtest -N xchat_loadtest \
    -e "SELECT (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM devices)" 2>/dev/null |
    awk '{ printf "Seeded %s users and %s devices\n", $1, $2 }'
}

cmd_smoke() {
  start_iam rsa 8
  "${COMPOSE[@]}" run --rm -T tools loadtest smoke -data /data
}

cmd_scenario() {
  local scenario="${1:?Usage: run.sh scenario A|B|C|D|E|F|G}" cert db_conns keepalive
  case "$scenario" in
    A) cert=rsa db_conns=8 keepalive=true ;;
    D) cert=rsa db_conns=32 keepalive=true ;;
    B) cert=rsa db_conns=32 keepalive=false ;;
    C) cert=ecdsa db_conns=32 keepalive=false ;;
    E) cert=ecdsa db_conns=32 keepalive=true ;;
    F) cert=none db_conns=32 keepalive=true ;;
    G) cert=none db_conns=32 keepalive=false ;;
    *)
      echo "Unknown scenario $scenario. Use A, B, C, D, E, F, or G." >&2
      exit 2
      ;;
  esac
  db_conns="${LOADTEST_POOL:-$db_conns}"
  if [[ ! -s "$DATA_DIR/targets.json" ]]; then
    echo "Missing $DATA_DIR/targets.json. Run: task loadtest:seed" >&2
    exit 1
  fi

  local result_dir
  result_dir="$DATA_DIR/results/$(date +%Y%m%d-%H%M%S)-$scenario"
  mkdir -p "$result_dir"
  printf 'SCENARIO=%s\nCERT=%s\nDB_CONNS=%s\nKEEPALIVE=%s\nINTERPOLATE=%s\nIAM_CPUS=4\nVEGETA_CPUS=%s\nDURATION=%s\n' \
    "$scenario" "$cert" "$db_conns" "$keepalive" "$INTERPOLATE" "$VEGETA_CPUS" "$DURATION" > "$result_dir/scenario.env"

  start_iam "$cert" "$db_conns"

  echo "Warm-up: 10s at 500 req/s (not recorded)" >&2
  attack 500 10s "$keepalive" > /dev/null

  # docker stats --no-stream needs about two seconds for one sample of all
  # containers. Each line gets the Unix time of the start of its sample.
  (
    while true; do
      now="$(date +%s)"
      docker stats --no-stream --format '{{.Name}},{{.CPUPerc}}' 2>/dev/null | sed "s/^/$now,/"
    done
  ) >> "$result_dir/stats.csv" &
  local sampler_pid=$!
  trap 'kill "$sampler_pid" 2>/dev/null || true' EXIT

  local rate questions_before questions_after success
  for rate in "${RATES[@]}"; do
    echo "Step: $rate req/s for $DURATION" >&2
    questions_before="$(mysql_questions)"
    attack "$rate" "$DURATION" "$keepalive" "${result_dir#"$DATA_DIR"/}/step-$rate-2xx.json" \
      > "$result_dir/step-$rate.json"
    questions_after="$(mysql_questions)"
    echo "$rate,$((questions_after - questions_before))" >> "$result_dir/steps.csv"

    success="$(jq -r '.success' "$result_dir/step-$rate.json")"
    echo "  success=$success throughput=$(jq -r '.throughput | floor' "$result_dir/step-$rate.json") req/s" >&2
    if awk -v success="$success" -v min="$MIN_SUCCESS" 'BEGIN { exit !(success < min) }'; then
      echo "Success is below $MIN_SUCCESS. IAM is past its limit, so the scenario stops." >&2
      break
    fi
    sleep "$REST_SECONDS"
  done

  # wait collects the stopped sampler, so bash does not report it.
  { kill "$sampler_pid" && wait "$sampler_pid"; } 2>/dev/null || true
  trap - EXIT

  loadtest_tool summarize -dir "$result_dir" -vegeta-cpus "$VEGETA_CPUS" | tee "$result_dir/summary.md"
  echo "Results: $result_dir" >&2
}

cmd_down() {
  "${COMPOSE[@]}" --profile tools down
}

cmd_clean() {
  "${COMPOSE[@]}" --profile tools down -v
  rm -rf -- "$DATA_DIR"
}

case "${1:-}" in
  up) cmd_up ;;
  seed) cmd_seed ;;
  smoke) cmd_smoke ;;
  scenario) cmd_scenario "${2:-}" ;;
  down) cmd_down ;;
  clean) cmd_clean ;;
  *)
    sed -n '3,31p' "$0" >&2
    exit 2
    ;;
esac
