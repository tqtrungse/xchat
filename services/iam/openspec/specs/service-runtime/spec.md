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

### Requirement: Validate all configuration before the database opens
IAM SHALL read and validate the HTTP, OIDC, ID generator, ticket signing, and hub
settings before it opens a database connection. A setting that is not valid SHALL
stop the start.

#### Scenario: Missing ticket signing key
- **WHEN** `TICKET_SIGNING_PRIVATE_KEY` is not a base64 Ed25519 seed of 32 bytes, or `TICKET_SIGNING_KEY_ID` is 0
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
30s, idle 15s, and request headers 16384 bytes. A negative timeout disables it.
The deadline of each use case SHALL be less than the write timeout.

#### Scenario: Slow client headers
- **WHEN** a client sends the headers slower than the read header timeout
- **THEN** IAM closes the connection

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
