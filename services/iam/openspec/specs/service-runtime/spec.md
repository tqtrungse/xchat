# service-runtime Specification

## Purpose

Defines how the IAM process starts, reports its health, reads its configuration,
and stops, so that a deployment can run it safely with several instances.

## Requirements

### Requirement: Configuration source
IAM SHALL read its configuration from `.prod.env` or `.local.env`, selected by the
`-env` flag (default `prod`). An environment variable overrides the file. The file
`cmd/.template.env` lists each key with its default.

#### Scenario: Unknown argument
- **WHEN** IAM starts with an extra argument
- **THEN** IAM exits with code 2

### Requirement: Secrets from AWS Secrets Manager
IAM SHALL read each secret from AWS Secrets Manager. The configuration SHALL hold
only the name or the ARN of a secret, in a `*_SECRET_ID` setting, and never its
value. `TICKET_SIGNING_SECRET_ID` names the secret of the ticket signing key ring.
The AWS SDK SHALL take the region, the credentials, and the endpoint from the
process environment. An error SHALL NOT contain a secret value.

#### Scenario: Key ring from AWS Secrets Manager
- **WHEN** `TICKET_SIGNING_SECRET_ID` names a secret that holds a valid key ring
- **THEN** IAM signs tickets with the key of `TICKET_SIGNING_KEY_ID` from that secret

#### Scenario: Secret cannot be read
- **WHEN** `TICKET_SIGNING_SECRET_ID` is empty, or IAM cannot read its secret, or the secret has no string value
- **THEN** IAM exits with an error and opens no database connection

### Requirement: Validate all configuration before the database opens
IAM SHALL read and validate the HTTP, OIDC, ID generator, ticket signing, and hub
settings before it opens a database connection. A setting that is not valid SHALL
stop the start.

#### Scenario: Missing ticket signing key
- **WHEN** the secret in `TICKET_SIGNING_SECRET_ID` is not a list of `version:base64` Ed25519 seeds of 32 bytes, or `TICKET_SIGNING_KEY_ID` is not in that list
- **THEN** IAM exits with an error and opens no database connection

#### Scenario: Version setting not valid
- **WHEN** `TICKET_SIGNING_KEY_ID` or `PASSWORD_PEPPER_CURRENT` is not a decimal integer in 1..255
- **THEN** IAM exits with an error and opens no database connection

#### Scenario: Hub descriptor not valid
- **WHEN** the file in `HUB_NOISE_DESCRIPTOR_FILE` is not a regular file, is larger than 4096 bytes, has an unknown or duplicate key, or has a value that is not valid
- **THEN** IAM exits with an error that does not contain the content of the file

### Requirement: Hub descriptor holds public data only
The hub descriptor file SHALL contain only `address`, `audience`, `key_id`,
`public_key`, `protocol`, and `version`. IAM SHALL reject a file with any other
key, such as a private key.

#### Scenario: Private key in the descriptor
- **WHEN** the descriptor has a `private_key` field
- **THEN** IAM does not start

### Requirement: Unique machine ID
Each running instance SHALL have its own machine ID for the Snowflake generator:
`SERVICE_ID << 8 | INSTANCE_ID`, each from 0 to 255. Without `INSTANCE_ID`, IAM
takes the ordinal of the StatefulSet pod name in Kubernetes.

#### Scenario: Outside Kubernetes without INSTANCE_ID
- **WHEN** `INSTANCE_ID` is not set and IAM does not run in Kubernetes
- **THEN** IAM does not start

#### Scenario: Missing SERVICE_ID
- **WHEN** `SERVICE_ID` is not set
- **THEN** IAM does not start

### Requirement: Health probes
IAM SHALL answer `GET /healthz` with 204 while the process runs. IAM SHALL answer
`GET /readyz` with 204 only after it can verify a token, and with 503 before that.
The probes need no token and do not go to the access log.

#### Scenario: JWKS not loaded
- **WHEN** IAM has started but has no key from the JWKS
- **THEN** `GET /readyz` gives 503 and `GET /healthz` gives 204

### Requirement: HTTP server limits
IAM SHALL apply these limits, each configurable: read header 5s, read 10s, write
30s, idle 75s, and request headers 16384 bytes. A negative timeout disables it.
The deadline of each use case SHALL be positive and less than the write timeout.
Behind a load balancer, the idle timeout of IAM MUST be longer than the idle
timeout of the load balancer, so that the load balancer closes each idle
connection first. The default of 75s is longer than the 60s default of the AWS
ALB and of an NGINX upstream.

#### Scenario: Slow client headers
- **WHEN** a client sends the headers slower than the read header timeout
- **THEN** IAM closes the connection

#### Scenario: Idle connection of a load balancer
- **WHEN** a load balancer with an idle timeout of 60s keeps a connection to IAM open without a request, and IAM uses the default idle timeout
- **THEN** IAM does not close the connection before 75s, so the load balancer closes it first

#### Scenario: Use case deadline not less than the write timeout
- **WHEN** a use case deadline is not positive or is not less than the write timeout
- **THEN** IAM does not start

### Requirement: Concurrent request limit
IAM SHALL let at most `HTTP_MAX_IN_FLIGHT_REQUESTS` requests under `/api` run at
the same time. Each request SHALL take a slot before IAM checks its token, and
SHALL give it back after the response. A request that finds no free slot SHALL
wait up to `HTTP_IN_FLIGHT_WAIT` for one. Then IAM SHALL answer 503 `busy` with
`Retry-After: 1`, count the rejection as `iam_in_flight_limit`, and not check
the token. The health probes SHALL NOT take a slot.

#### Scenario: Free slot
- **WHEN** fewer than `HTTP_MAX_IN_FLIGHT_REQUESTS` requests run
- **THEN** IAM handles the new request without a wait

#### Scenario: Slot comes free during the wait
- **WHEN** all slots are taken, and a request ends within `HTTP_IN_FLIGHT_WAIT`
- **THEN** the waiting request takes the free slot and IAM handles it

#### Scenario: No slot within the wait
- **WHEN** all slots are taken for longer than `HTTP_IN_FLIGHT_WAIT`
- **THEN** IAM answers 503 `busy` with `Retry-After: 1` and counts `iam_in_flight_limit`
- **AND** IAM does not verify the token

#### Scenario: Client leaves during the wait
- **WHEN** the client closes the connection while its request waits for a slot
- **THEN** IAM stops the wait, does not handle the request, and does not count a rejection

#### Scenario: Health probes under load
- **WHEN** all slots are taken and the load balancer calls `GET /readyz`
- **THEN** IAM answers the probe as `Health probes` defines

### Requirement: Concurrent request limit settings
`HTTP_MAX_IN_FLIGHT_REQUESTS` SHALL be 256 by default, and a negative value
SHALL disable the limit. `HTTP_IN_FLIGHT_WAIT` SHALL be 10ms by default, a
negative value SHALL disable the wait, and a positive value SHALL be less than a
positive write timeout. The default fits 4 CPUs: 256 ticket requests, at about
150 µs of CPU each, finish in about 10ms. Without a limit, an overload gives
each request a smaller share of the CPU, the requests pass their deadline, and
the throughput falls.

#### Scenario: Limit disabled
- **WHEN** `HTTP_MAX_IN_FLIGHT_REQUESTS` is negative
- **THEN** IAM handles each request without a slot

#### Scenario: No wait
- **WHEN** `HTTP_IN_FLIGHT_WAIT` is negative and all slots are taken
- **THEN** IAM answers 503 `busy` at once

#### Scenario: Wait not less than the write timeout
- **WHEN** `HTTP_IN_FLIGHT_WAIT` is positive and is not less than a positive write timeout
- **THEN** IAM does not start

### Requirement: Database statement parameters
IAM SHALL give each value of a request to MySQL only as a statement parameter,
and never in the SQL text. When `SQL_DATABASE_INTERPOLATE_PARAMS` is true, the
driver escapes the parameters into the SQL text, so that a statement needs one
round trip. Each connection SHALL then use the charset utf8mb4 and SHALL NOT
allow multiple statements. `SQL_DATABASE_INTERPOLATE_PARAMS` is false by
default, and `cmd/.template.env` sets it to true.

#### Scenario: Value with a quote
- **WHEN** a value of a request contains `'` or `\`, with or without `SQL_DATABASE_INTERPOLATE_PARAMS`
- **THEN** MySQL gets the value as data, and the statement does not change

### Requirement: Graceful shutdown
On the first SIGINT or SIGTERM, IAM SHALL stop new requests and wait at most 30
seconds for the active requests. A second signal SHALL close each connection at
once. IAM closes the database after the server stops, then flushes the log.

#### Scenario: Normal stop
- **WHEN** IAM gets SIGTERM and the active requests end within 30 seconds
- **THEN** IAM exits with code 0

#### Scenario: Second signal
- **WHEN** IAM gets a second signal during the wait
- **THEN** IAM closes each connection at once and exits with code 1
