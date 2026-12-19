# Spec Delta

## MODIFIED Requirements

### Requirement: Credential storage
IAM SHALL store only `HMAC-SHA256(pepper, credential)` and the version of the
pepper. IAM SHALL NOT store or log the credential. IAM clears the request buffer of
the credential after the request. IAM SHALL compare hashes in constant time.

#### Scenario: Database dump
- **WHEN** an attacker gets a copy of the users table but not the pepper
- **THEN** the attacker cannot test a password guess offline

#### Scenario: Database dump and pepper
- **WHEN** an attacker gets the users table and the pepper
- **THEN** the attacker must still run Argon2id for each password guess

## ADDED Requirements

### Requirement: Server key for the credential hash
IAM SHALL read each pepper at start from the AWS Secrets Manager secret that
`PASSWORD_PEPPER_SECRET_ID` names. A pepper SHALL have at least 32 random bytes.
The pepper SHALL NOT be in the database, in the configuration, in the repository,
or in a log.

#### Scenario: Pepper too short
- **WHEN** a configured pepper has fewer than 32 bytes
- **THEN** IAM does not start

### Requirement: Pepper versions
Each pepper SHALL have a version from 1 to 255. IAM SHALL hash each new credential
with the pepper that `PASSWORD_PEPPER_CURRENT` names, and SHALL verify a stored hash
with the pepper of its stored version.

#### Scenario: Rotation
- **WHEN** an operator adds pepper version 2 and sets it as current
- **THEN** new users get hashes of version 2
- **AND** users with hashes of version 1 can still register a device

#### Scenario: Pepper of a stored version is missing
- **WHEN** a stored hash has a version that the configuration does not have
- **THEN** IAM answers 500 `internal_error` and logs the version, not the hash

## REMOVED Requirements

### Requirement: Bounded hash work
**Reason**: An HMAC takes microseconds, so concurrent hash operations need no limit
and cannot overload the CPU.
**Migration**: No client change. A client still handles 503 `busy`, which IAM gives
for a database lock conflict or the end of the deadline.
