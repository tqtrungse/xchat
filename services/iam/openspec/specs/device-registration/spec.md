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

### Requirement: Register request rate limit
IAM SHALL limit the rate of register requests for each user with a token bucket,
with the same limiter and responses as `device-ticket`. The limit has its own
settings: `HTTP_REGISTER_DEVICE_RATE_LIMIT_INTERVAL`,
`HTTP_REGISTER_DEVICE_RATE_LIMIT_BURST`, and
`HTTP_REGISTER_DEVICE_RATE_LIMIT_MAX_ENTRIES`. Zero or an absent key uses the
default of the limiter. IAM SHALL check the limit after the token checks and
before it reads the body. A rejected request SHALL NOT use a token, and SHALL
NOT reach the use case.

IAM SHALL count the rejections of this limiter with labels of this route only:
`iam_register_rate_limit` for the quota and `iam_register_rate_limit_capacity`
for a full table. The labels `iam_issue_ticket_rate_limit` and
`iam_issue_ticket_rate_limit_capacity` stay for `POST /api/device/ticket`.

#### Scenario: User exceeds the register rate limit
- **WHEN** a user sends more register requests than the burst in the configured
  interval allows
- **THEN** IAM answers 429 `too_many_requests` with a `Retry-After` header, and
  does not call the use case
- **AND** IAM counts the rejection as `iam_register_rate_limit`

#### Scenario: Register limiter table is full
- **WHEN** the register limiter has no free bucket for a new user
- **THEN** IAM answers 503 `busy` with a random `Retry-After` from 5 to 10
  seconds, and counts the rejection as `iam_register_rate_limit_capacity`

#### Scenario: Token without the phone hash
- **WHEN** the token has no phone hash
- **THEN** IAM answers 401 and the request does not use the quota of the user

### Requirement: Register limiter table size check at start
When `HTTP_REGISTER_DEVICE_RATE_LIMIT_PEAK_USERS_PER_SECOND` is more than zero,
IAM SHALL NOT start if the maximum number of buckets of the register limiter is
less than this value multiplied by the refill interval in seconds. The check
SHALL use the effective values, with the defaults of the limiter, and SHALL run
before the database opens. A negative value SHALL stop the start. The check is
apart from the check of `device-ticket`.

#### Scenario: Register table too small for the peak
- **WHEN** the peak is 10 users per second, the interval is 1 minute, and the
  maximum number of buckets is 599
- **THEN** IAM does not start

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
the phone hash, and the external ID (`sub`) of the token all match the stored
user. Each mismatch SHALL give the same response as an invalid field, so the
response does not show which value is wrong or whether the user exists.

#### Scenario: Wrong password
- **WHEN** the credential does not match the stored hash
- **THEN** IAM answers 400 `invalid_request`

#### Scenario: Correct password but another username
- **WHEN** the credential matches but `username` is not the stored username
- **THEN** IAM answers 400 `invalid_request`

#### Scenario: Correct credentials but another external ID
- **WHEN** the credential, username, and phone hash match but `sub` is not the stored `users.external_id`
- **THEN** IAM answers 400 `invalid_request`

#### Scenario: Equal response time
- **WHEN** the username, the phone hash, or the external ID is wrong
- **THEN** IAM still runs the credential check, so the response time does not show the cause

### Requirement: Wait after failed credential checks
IAM SHALL count the failed credential checks of each existing user in
`users.failed_attempts`. Each mismatch of the credential, the username, the
phone hash, or the external ID counts. A server error does not count. The count
stops at 255. After a failure, IAM SHALL set `users.retry_after` from the new
count: no wait for 1 to 2 failures, 15 minutes for 3 to 5 failures, and 24 hours
for 6 or more failures. The transaction SHALL commit the count, and IAM SHALL
answer 400 `invalid_request` after the commit. If the commit fails, IAM answers
503 `busy` or 500 `internal_error`, as for any other database error.

While `retry_after` is in the future, IAM SHALL NOT check the credentials and
SHALL answer 429 `too_many_attempts` with the header `Retry-After`. The value is
the remaining wait in whole seconds, rounded up, and at least 1. A successful
credential check SHALL set the count to 0 and clear `retry_after` in the
transaction of the device. If that transaction fails, the count stays.

#### Scenario: Third wrong password
- **WHEN** the user has 2 failed checks and sends a wrong password
- **THEN** IAM stores 3 failed checks and a wait of 15 minutes
- **AND** IAM answers 400 `invalid_request`

#### Scenario: Request during the wait
- **WHEN** `retry_after` is 10 minutes in the future
- **THEN** IAM answers 429 `too_many_attempts` with `Retry-After: 600`
- **AND** IAM does not check the credentials and does not change the count

#### Scenario: Sixth wrong password
- **WHEN** the wait ended, the user has 5 failed checks, and sends a wrong password
- **THEN** IAM stores 6 failed checks and a wait of 24 hours
- **AND** IAM answers 400 `invalid_request`

#### Scenario: Correct password after the wait
- **WHEN** the wait ended and the user sends the correct credentials
- **THEN** IAM sets the count to 0, clears `retry_after`, and adds the device

#### Scenario: Different external ID
- **WHEN** the token `sub` does not match the stored `users.external_id`
- **THEN** IAM stores one more failed check and answers 400 `invalid_request`

### Requirement: Signals of a password guess
IAM SHALL log each failed credential check after the commit of the count, with
`user_id` and the new `failed_attempts`. A check that sets `retry_after` SHALL
log at the level warn with the message `credential check failed, user must
wait` and the field `retry_after`. Any other failed check SHALL log at the level
info with the message `credential check failed`. If the count is not committed,
IAM SHALL NOT log the failed check. The log SHALL NOT contain the username, the
phone hash, or the credential.

IAM SHALL count a failed credential check as the rejection
`iam_register_credential`, apart from `iam_request_body`. IAM SHALL count a
request that gets 429 `too_many_attempts` as the rejection
`iam_register_attempts_wait`. The response body SHALL NOT change: a wrong
credential still gives the same 400 `invalid_request` as an invalid field.

#### Scenario: Failure that starts the wait
- **WHEN** a wrong password sets a wait of 15 minutes
- **THEN** IAM logs a warning with `user_id`, `failed_attempts`, and `retry_after`
- **AND** IAM counts the request as `iam_register_credential`

#### Scenario: Invalid field
- **WHEN** a field of the request is not valid
- **THEN** IAM counts the request as `iam_request_body` and not as `iam_register_credential`

#### Scenario: Request during the wait
- **WHEN** IAM answers 429 `too_many_attempts`
- **THEN** IAM counts the request as `iam_register_attempts_wait`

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
token expires. The client SHALL NOT call `POST /api/device/logout` during this flow.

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

### Requirement: Check with the current credentials
For an existing user, IAM SHALL check the credentials against the stored values that
are current when it adds the device. A change of the stored credentials during a
request SHALL NOT let the request add a device with the old credentials, and SHALL
NOT give 503 `busy`.

#### Scenario: Credentials change during the request
- **WHEN** another operation changes the stored credential while a register request runs
- **THEN** the register request checks either the old or the new credential, and adds the device only if that check passes
- **AND** IAM does not answer 503 `busy` because of the change

#### Scenario: Two first registrations at the same time
- **WHEN** two new users with different user IDs register at the same time
- **THEN** both requests get 201, and neither request fails with a deadlock
