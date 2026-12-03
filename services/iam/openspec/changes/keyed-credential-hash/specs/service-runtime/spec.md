# Spec Delta

## MODIFIED Requirements

### Requirement: Validate all configuration before the database opens
IAM SHALL read and validate the HTTP, OIDC, ID generator, ticket signing, hub, and
password pepper settings before it opens a database connection. A setting that is
not valid SHALL stop the start.

#### Scenario: Missing ticket signing key
- **WHEN** `TICKET_SIGNING_PRIVATE_KEY` is not a base64 Ed25519 seed of 32 bytes, or `TICKET_SIGNING_KEY_ID` is 0
- **THEN** IAM exits with an error and opens no database connection

#### Scenario: Hub descriptor not valid
- **WHEN** the file in `HUB_NOISE_DESCRIPTOR_FILE` is not a regular file, is larger than 4096 bytes, has an unknown or duplicate key, or has a value that is not valid
- **THEN** IAM exits with an error that does not contain the content of the file

#### Scenario: Current pepper not configured
- **WHEN** `PASSWORD_PEPPER_CURRENT` names a version that `PASSWORD_PEPPER_KEYS` does not have
- **THEN** IAM exits with an error that does not contain a pepper value, and opens no database connection
