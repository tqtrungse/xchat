# Spec Delta

## MODIFIED Requirements

### Requirement: Secrets from AWS Secrets Manager
IAM SHALL read each secret from AWS Secrets Manager. The configuration SHALL hold
only the name or the ARN of a secret, in a `*_SECRET_ID` setting, and never its
value. `TICKET_SIGNING_SECRET_ID` names the secret of the ticket signing key ring.
`PASSWORD_PEPPER_SECRET_ID` names the secret of the password pepper key ring. The
AWS SDK SHALL take the region, the credentials, and the endpoint from the process
environment. An error SHALL NOT contain a secret value.

#### Scenario: Key ring from AWS Secrets Manager
- **WHEN** `TICKET_SIGNING_SECRET_ID` names a secret that holds a valid key ring
- **THEN** IAM signs tickets with the key of `TICKET_SIGNING_KEY_ID` from that secret

#### Scenario: Pepper key ring from AWS Secrets Manager
- **WHEN** `PASSWORD_PEPPER_SECRET_ID` names a secret that holds a valid key ring
- **THEN** IAM hashes each new credential with the pepper of `PASSWORD_PEPPER_CURRENT` from that secret

#### Scenario: Secret cannot be read
- **WHEN** `TICKET_SIGNING_SECRET_ID` or `PASSWORD_PEPPER_SECRET_ID` is empty, or IAM cannot read its secret, or the secret has no string value
- **THEN** IAM exits with an error and opens no database connection

### Requirement: Validate all configuration before the database opens
IAM SHALL read and validate the HTTP, OIDC, ID generator, ticket signing, hub, and
password pepper settings before it opens a database connection. A setting that is
not valid SHALL stop the start.

#### Scenario: Missing ticket signing key
- **WHEN** the secret in `TICKET_SIGNING_SECRET_ID` is not a list of `version:base64` Ed25519 seeds of 32 bytes, or `TICKET_SIGNING_KEY_ID` is not in that list
- **THEN** IAM exits with an error and opens no database connection

#### Scenario: Version setting not valid
- **WHEN** `TICKET_SIGNING_KEY_ID` or `PASSWORD_PEPPER_CURRENT` is not a decimal integer in 1..255
- **THEN** IAM exits with an error and opens no database connection

#### Scenario: Hub descriptor not valid
- **WHEN** the file in `HUB_NOISE_DESCRIPTOR_FILE` is not a regular file, is larger than 4096 bytes, has an unknown or duplicate key, or has a value that is not valid
- **THEN** IAM exits with an error that does not contain the content of the file

#### Scenario: Current pepper not configured
- **WHEN** `PASSWORD_PEPPER_CURRENT` names a version that the secret in `PASSWORD_PEPPER_SECRET_ID` does not have
- **THEN** IAM exits with an error that does not contain a pepper value, and opens no database connection
