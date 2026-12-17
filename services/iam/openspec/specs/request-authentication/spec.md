# request-authentication Specification

## Purpose

Defines how IAM accepts an OIDC access token on each `/api` request, and the
contract for the private `ext` claim that the identity provider puts in the token.

## Requirements

### Requirement: Bearer token on each API request
IAM SHALL require an `Authorization: Bearer <token>` header on each request under
`/api`. The scheme name is not case sensitive.

#### Scenario: No Authorization header
- **WHEN** a request to `/api/...` has no `Authorization` header
- **THEN** IAM answers 401 with the body error `invalid_request`
- **AND** the `WWW-Authenticate` header is `Bearer` with the realm only, without an error attribute (RFC 6750 section 3)

#### Scenario: Header without a Bearer token
- **WHEN** the header has another scheme, or the token after `Bearer` is empty
- **THEN** IAM answers 401 with the error `invalid_request`
- **AND** the `WWW-Authenticate` header has the realm, `error`, and `error_description`

### Requirement: Token verification
IAM SHALL accept a token only if its RS256 signature verifies with a key from the
configured JWKS, its `iss` equals the configured issuer, its `aud` contains the
configured audience, and it has an `exp` claim that is not in the past. IAM allows
a clock skew of 10 seconds (`jwt.ClockSkew`), so it accepts a token until `exp`
plus 10 seconds.

#### Scenario: Token that does not verify
- **WHEN** the signature, the issuer, the audience, or the expiry is not valid, or the token uses an algorithm other than RS256
- **THEN** IAM answers 401 with the error `invalid_token` and the description `failed to verify token`

#### Scenario: No verification key yet
- **WHEN** IAM has not loaded a key from the JWKS
- **THEN** IAM answers 503 with the error `server_error`

### Requirement: OIDC endpoints use HTTPS
IAM SHALL accept an issuer URL and a JWKS URL only with the `https` scheme. The
`http` scheme is accepted only for a loopback host, for local development.

#### Scenario: HTTP URL to a remote host
- **WHEN** the configured JWKS URL is `http://` and the host is not a loopback address
- **THEN** IAM does not start

### Requirement: User identity from the ext claim
IAM SHALL take the user ID from `ext.user_id` and the external ID from `sub`.
`ext.user_id` MUST be a UUIDv7 (RFC 9562) in the canonical text form of 36
characters, for example `"0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d"`. IAM parses it
to its 16 bytes, so upper case and lower case hex digits give the same user.
IAM stores the 16 bytes in `users.id` and `devices.user_id`, which are
`BINARY(16)` columns.

#### Scenario: Missing or invalid user ID
- **WHEN** `ext.user_id` is absent, empty, not in the canonical text form, or not a
  UUIDv7 (another version, another variant, or the nil UUID), or `sub` is empty
- **THEN** IAM answers 401 with the error `invalid_token`

### Requirement: Token ID from the ext claim
IAM SHALL take the token ID from `ext.token_id`. The value MUST be a UUIDv4
(RFC 9562) in the canonical text form of 36 characters, for example
`"f47ac10b-58cc-4372-a567-0e02b2c3d479"`. IAM parses it to its 16 bytes, so upper
case and lower case hex digits give the same token ID. IAM uses the 16 bytes as
the ID in `revoked_tokens`.

#### Scenario: Missing or invalid token ID
- **WHEN** `ext.token_id` is absent, empty, not in the canonical text form, or is
  not a UUIDv4 (another version, another variant, or the nil UUID)
- **THEN** IAM answers 401 with the error `invalid_token`

### Requirement: Phone hash from the identity provider
The identity provider SHALL put `ext.phone_hash` in the token only after the user
proves the phone number with a one-time code. The value is
`base64(HMAC-SHA256(PHONE_HASH_KEY, phone_e164)[:16])`, with standard base64.
The client SHALL NOT send the phone number or its hash in a request body.

#### Scenario: Token without a phone hash on a route that needs it
- **WHEN** `POST /api/device/register` gets a valid token without `ext.phone_hash`
- **THEN** IAM answers 401 with the error `invalid_token`

#### Scenario: Phone hash of the wrong length
- **WHEN** `ext.phone_hash` does not decode to exactly 16 bytes
- **THEN** the register request fails with 400 `invalid_request`

### Requirement: Phone hash key stays in the identity provider
The HMAC key `PHONE_HASH_KEY` SHALL exist only in the secrets of the identity
provider. IAM SHALL NOT hold it, and SHALL store the hash exactly as the token
gives it. The key SHALL NOT change, because each stored hash depends on it.

#### Scenario: Search by phone in the future
- **WHEN** a later feature looks up a user by phone number
- **THEN** it computes the hash with the same formula and the same key in the identity provider
- **AND** IAM compares only hash values

### Requirement: Identity provider denies a token without a verified phone
The identity provider SHALL deny the token when the user has no verified phone
number. The `ext` object SHALL contain only the values that IAM needs.

#### Scenario: Login without a phone number
- **WHEN** a user signs in through a connection that gives no verified phone number
- **THEN** the identity provider does not issue an access token for the IAM audience
