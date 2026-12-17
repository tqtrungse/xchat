# logout Specification

## Purpose

Defines `POST /api/logout`: the client ends the session of the user. IAM records
the access token as revoked in `revoked_tokens`, then gives the client the Auth0
logout URL. The client revokes its refresh token at Auth0, then calls the URL to
end the Auth0 session. The Auth0 logout URL does not revoke refresh tokens.

## Requirements

### Requirement: Logout request
The client SHALL send `POST /api/logout` with the bearer access token and no
request body. IAM SHALL authenticate the request as `request-authentication`
defines. IAM SHALL take the token ID from `ext.token_id` and the expiry time from
`exp`.

#### Scenario: Valid token
- **WHEN** a client calls `POST /api/logout` with a valid, unexpired token
- **THEN** IAM reads the token ID and the expiry time from the token claims

#### Scenario: Invalid or expired token
- **WHEN** the token does not pass `request-authentication`, or it is expired
- **THEN** IAM answers 401 with the error `invalid_token` and does not write to `revoked_tokens`

#### Scenario: Missing or invalid token ID
- **WHEN** `ext.token_id` is absent or is not a canonical UUIDv4
- **THEN** IAM answers 401 with the error `invalid_token` and does not write to `revoked_tokens`

### Requirement: Record the revoked token
IAM SHALL insert a row in `revoked_tokens` with the 16 bytes of the token ID and
`expires_at` equal to the `exp` claim plus the clock skew of
`request-authentication` (10 seconds) before it answers the request. IAM accepts
the token until this time, so a row that ends at `exp` lets the token get device
tickets again for the last 10 seconds. IAM SHALL keep an existing row with the
same token ID and SHALL NOT return an error for a repeated logout. IAM SHALL NOT
call the Auth0 logout URL.

#### Scenario: First logout
- **WHEN** a client calls `POST /api/logout` with a valid token whose ID has no row
- **THEN** IAM inserts the row with `expires_at` equal to `exp` plus 10 seconds and answers 200 with `logout_url`

#### Scenario: Repeated logout
- **WHEN** a client calls `POST /api/logout` again with a token whose ID already has a row
- **THEN** IAM keeps the row, answers 200, and returns the Auth0 logout URL

#### Scenario: Revocation storage failure
- **WHEN** IAM cannot insert the row in `revoked_tokens`
- **THEN** IAM answers 500 `internal_error` and returns no `logout_url`
- **AND** IAM writes the cause only to its log

#### Scenario: Storage deadline
- **WHEN** the deadline of the logout use case expires before IAM inserts the row
- **THEN** IAM answers 503 `busy` with `Retry-After: 1` and returns no `logout_url`

### Requirement: Auth0 logout URL
IAM SHALL answer 200 with a JSON object that has `logout_url` after it records the
token as revoked. The URL SHALL come from `HTTP_SERVER_OIDC_LOGOUT_URL`. It SHALL
point to the Auth0 logout endpoint of the configured OIDC issuer and SHALL
contain the configured client ID and post-logout redirect URL. When the client
opens the URL, Auth0 SHALL end the Auth0 session. The URL SHALL NOT be the only
step of a logout, because Auth0 does not revoke refresh tokens at this endpoint.

#### Scenario: Successful response
- **WHEN** IAM records the revoked token
- **THEN** IAM answers 200 with `{"logout_url":"<Auth0 logout URL>"}`
- **AND** the URL points to Auth0 and carries the client ID and the post-logout redirect URL

### Requirement: Refresh token revocation
The client SHALL revoke its refresh token with the Auth0 revocation endpoint
(`POST /oauth/revoke` with `client_id` and `token`). The application is a public
client: its token endpoint authentication method is `none`, so the request has no
client secret. IAM does not receive the refresh token and does not call this
endpoint.

#### Scenario: Refresh token revoked
- **WHEN** the client revokes its refresh token after IAM answers 200
- **THEN** Auth0 invalidates all refresh tokens of the grant
- **AND** a later `/oauth/token` request with one of these refresh tokens fails

#### Scenario: Revocation fails
- **WHEN** the revocation request has a network error or Auth0 answers 5xx or 429
- **THEN** the client retries the request with backoff before it discards the refresh token

### Requirement: Auth0 refresh token settings
The Auth0 tenant SHALL enable Refresh Token Rotation with reuse detection and
"Refresh Token Revocation Deletes Grant". With the second setting, a revocation
deletes the grant and invalidates all refresh tokens of the same user,
application, and audience, also the refresh tokens of the other devices of the
user. An access token that Auth0 issued before the revocation stays valid until
its `exp`. IAM blocks only the access token of the logout request.

#### Scenario: Other device of the user
- **WHEN** another device of the same user tries to refresh its token after the logout
- **THEN** Auth0 rejects the refresh and the device must log in again
- **AND** the current access token of that device works until its `exp`

#### Scenario: Reused refresh token
- **WHEN** a party sends a refresh token that Auth0 already rotated
- **THEN** Auth0 detects the reuse and invalidates the whole token family

### Requirement: Client logout order
The client SHALL call `POST /api/logout` first. After IAM answers 200, the client
SHALL revoke its refresh token, then open `logout_url`, then discard its local
session. The client SHALL NOT revoke the refresh token or open an Auth0 logout
URL when IAM answers an error, because it then still has a working session to
retry the logout.

#### Scenario: Client logout
- **WHEN** the user chooses logout
- **THEN** the client calls `POST /api/logout` with the access token
- **AND** IAM records the token in `revoked_tokens` and answers with `logout_url`
- **AND** the client revokes its refresh token with `POST /oauth/revoke`
- **AND** the client opens `logout_url`, Auth0 ends the session, and the client discards its local session

#### Scenario: IAM rejects logout
- **WHEN** IAM answers 4xx or 5xx to `POST /api/logout`
- **THEN** the client does not revoke the refresh token and does not open an Auth0 logout URL

#### Scenario: First call lost the response
- **WHEN** the client repeats `POST /api/logout` after a lost response
- **THEN** IAM keeps the existing row and answers with `logout_url` again
