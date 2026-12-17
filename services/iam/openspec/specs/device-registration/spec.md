# device-registration Specification

## Purpose

Defines `POST /api/device/register`: how a phone-verified user creates the account
on the first device, adds more devices later, and gets the device ID again after
a lost response.

## Requirements

### Requirement: Register request
The client SHALL send a JSON body with `username`, `password`, `device_name`,
`device_peer_pub`, and `device_identity_pub`. The byte fields are standard base64.
The user ID, the external ID, and the phone hash come from the token only.

#### Scenario: Valid first request
- **WHEN** a client with a valid token sends all fields with valid values
- **THEN** IAM answers 201 with `{"device_id":"<decimal string>"}`

### Requirement: Input validation
IAM SHALL reject the request with 400 `invalid_request` if a field is not valid.
`username` has 3 to 64 characters from `a-z`, `0-9`, `.`, `_`, `-`. `password` has
32 bytes (see `password-credential`). `device_name` has 1 to 128 bytes of UTF-8.

#### Scenario: Username with upper case
- **WHEN** `username` is `Alice`
- **THEN** IAM answers 400 `invalid_request`

#### Scenario: Device name with only spaces or a control character
- **WHEN** `device_name` is `"   "`, or contains a control or format character such as U+202E
- **THEN** IAM answers 400 `invalid_request`

#### Scenario: Password of a wrong length
- **WHEN** `password` does not decode to exactly 32 bytes
- **THEN** IAM answers 400 `invalid_request`

### Requirement: Device public keys
`device_identity_pub` SHALL be a canonical Ed25519 public key of 32 bytes that is
not a small-order point. `device_peer_pub` SHALL be a canonical X25519 public key
of 32 bytes that is not a low-order point.

#### Scenario: Non-canonical X25519 key
- **WHEN** `device_peer_pub` has the top bit set, or its value is 2^255-19 or more
- **THEN** IAM answers 400 `invalid_request`

#### Scenario: Small-order identity key
- **WHEN** `device_identity_pub` is a small-order Ed25519 point
- **THEN** IAM answers 400 `invalid_request`

### Requirement: First registration creates the user
If no user has the ID of the token, IAM SHALL create the user and the device in
one transaction. The user and the device start in the active state.

#### Scenario: New user
- **WHEN** the token has a user ID that IAM does not know
- **THEN** IAM stores the user with the username, the phone hash, and a hash of the credential
- **AND** IAM stores the device and answers 201 with its ID

#### Scenario: Username of another user
- **WHEN** another user already has the username
- **THEN** IAM answers 409 `user_exists` and creates nothing

#### Scenario: Phone hash of another user
- **WHEN** another user already has the phone hash of the token
- **THEN** IAM answers 409 `phone_exists` and creates nothing

#### Scenario: Two first requests at the same time
- **WHEN** two requests create the same user ID at the same time
- **THEN** one succeeds and the other gets 503 `busy`
- **AND** a new try of the second request continues as for an existing user

### Requirement: Existing user proves the credentials
For an existing user, IAM SHALL add a device only if the credential, the username,
and the phone hash of the token all match the stored user. Each mismatch SHALL give
the same response as an invalid field, so the response does not show which value
is wrong or whether the user exists.

#### Scenario: Wrong password
- **WHEN** the credential does not match the stored hash
- **THEN** IAM answers 400 `invalid_request`

#### Scenario: Correct password but another username
- **WHEN** the credential matches but `username` is not the stored username
- **THEN** IAM answers 400 `invalid_request`

#### Scenario: Equal response time
- **WHEN** the username or the phone hash is wrong
- **THEN** IAM still runs the credential check, so the response time does not show the cause

### Requirement: Locked user
IAM SHALL NOT add a device for a user in the locked state.

#### Scenario: Locked user
- **WHEN** the stored user is locked
- **THEN** IAM answers 403 `user_locked`

### Requirement: Device limit
A user SHALL have at most 5 devices that are not deleted. A locked device counts.

#### Scenario: Sixth device
- **WHEN** the user has 5 devices and sends new keys
- **THEN** IAM answers 403 `max_devices_reached`

### Requirement: Repeated request after a lost response
If the user already has an active device with the same `device_identity_pub` and
the same `device_peer_pub`, IAM SHALL answer 201 with the ID of that device and
SHALL NOT add a device. This check runs before the device limit check.

#### Scenario: Retry with the same keys
- **WHEN** the first response is lost and the client sends the same request again
- **THEN** IAM answers 201 with the same `device_id`

#### Scenario: Retry at the device limit
- **WHEN** the lost request added the fifth device and the client sends it again
- **THEN** IAM answers 201 with the ID of the fifth device, not 403

#### Scenario: Same identity key, another peer key
- **WHEN** the identity key matches an active device of the user but the peer key does not
- **THEN** IAM answers 409 `device_exists`

### Requirement: Keys of another device
IAM SHALL answer 409 `device_exists` when a device that is not deleted already has
the identity key or the peer key, and the request is not a repeat as defined above.
IAM SHALL NOT return the ID of a device of another user.

#### Scenario: Identity key of another user
- **WHEN** the identity key belongs to a device of another user
- **THEN** IAM answers 409 `device_exists` without a device ID

#### Scenario: Locked device with the same keys
- **WHEN** the user has a locked device with the same keys
- **THEN** IAM answers 409 `device_exists`

### Requirement: Client contract for retries
The client SHALL make the device keys one time, store them before it sends the
request, and send the same keys on each retry until it gets a final answer.

#### Scenario: Client loses the response
- **WHEN** the client gets no response
- **THEN** it sends the same request with the same keys, and IAM gives the same device ID

### Requirement: Concurrent change of credentials
IAM SHALL check the credentials again under a lock of the user row. If the stored
username, credential hash, or phone hash changed after the first check, IAM SHALL
answer 503 `busy`.

#### Scenario: Credentials change during the request
- **WHEN** another request changes the stored credential between the check and the write
- **THEN** IAM answers 503 `busy` and adds no device

### Requirement: Device ID
IAM SHALL make each device ID with its Snowflake generator. The ID is a nonzero
64-bit integer. The response gives it as a decimal string.

#### Scenario: JavaScript client
- **WHEN** a JavaScript client reads `device_id`
- **THEN** it reads a string, so no precision is lost above 2^53

### Requirement: Token revocation is not checked
IAM SHALL NOT check `revoked_tokens` for `POST /api/device/register`. IAM SHALL
handle a valid access token as usual even when `ext.token_id` has a row in
`revoked_tokens`. The request SHALL still pass `request-authentication`, which
requires a valid `ext.token_id`.

#### Scenario: Token ID in revoked_tokens
- **WHEN** a client calls `POST /api/device/register` with a verified, unexpired
  token whose `ext.token_id` has a row in `revoked_tokens`
- **THEN** IAM does not reject the request because of the row
- **AND** IAM answers as the register requirements define for the request fields
  and the stored user and device

### Requirement: Client contract during registration
The client SHALL NOT show a logout action while the device registration flow runs.
The flow SHALL end when registration succeeds, registration fails, or the access
token expires. The client SHALL NOT call `POST /api/logout` during this flow.

#### Scenario: Registration succeeds
- **WHEN** the client receives 201 from `POST /api/device/register`
- **THEN** the registration flow ends, and the client shows no logout action before
  that answer

#### Scenario: Registration fails
- **WHEN** the client receives an error from `POST /api/device/register`
- **THEN** the registration flow ends with that error

#### Scenario: Token expires
- **WHEN** the access token expires during the registration flow
- **THEN** the registration flow ends without a logout call
