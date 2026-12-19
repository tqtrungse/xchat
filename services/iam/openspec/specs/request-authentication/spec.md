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

### Requirement: User ID creation in the identity provider
The identity provider SHALL create a UUIDv7 user ID on the first login of each
user and store it in the app metadata key `iam_user_id`. It SHALL put this ID in
`ext.user_id` in the token of that login and in each later token of the user.
The identity provider MUST take the new ID for the claim from a local variable.
It MUST NOT read `event.user.app_metadata` after it calls
`api.user.setAppMetadata`, because that call does not change the event object.

#### Scenario: First login creates the user ID
- **WHEN** a user has no `iam_user_id` in the app metadata and completes a login
- **THEN** the identity provider stores a new UUIDv7 in `iam_user_id`
- **AND** `ext.user_id` in the token of that login is that UUIDv7

#### Scenario: Later login reuses the user ID
- **WHEN** a user has an `iam_user_id` in the app metadata and completes a login
- **THEN** `ext.user_id` in the token is the stored value

### Requirement: User ID validation in the identity provider
The identity provider MUST reject the login when `iam_user_id` does not match a
UUIDv7 in the canonical text form.

#### Scenario: Stored user ID is not a UUIDv7
- **WHEN** `iam_user_id` in the app metadata does not match a UUIDv7 in the canonical text form
- **THEN** the login fails with an error
- **AND** the identity provider does not issue a token for the IAM audience

### Requirement: User ID creation does not race
The identity provider SHALL create the user ID in the post-login trigger without
a lock. With a passwordless SMS connection, the identity provider accepts only
the newest one-time code, and it invalidates each code after use. Thus two
successful logins for the same phone number cannot occur at the same time.

#### Scenario: Concurrent logins for the same phone number
- **WHEN** two logins for the same phone number use the passwordless SMS connection
- **THEN** the identity provider accepts at most one one-time code
- **AND** only one login creates the user ID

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
proves the phone number with a one-time code. The identity provider MUST check
that the phone number matches the E.164 format `^\+[1-9]\d{1,14}$` before it
computes the hash. It MUST NOT change the phone number before the check. The value
is `base64(HMAC-SHA256(PHONE_HASH_KEY, phone_e164)[:16])`, with standard base64.
The client SHALL NOT send the phone number or its hash in a request body.

#### Scenario: Phone number is not E.164
- **WHEN** the verified phone number does not match `^\+[1-9]\d{1,14}$`
- **THEN** the identity provider denies the token with the reason `phone_number_not_e164`

#### Scenario: Token without a phone hash on a route that needs it
- **WHEN** `POST /api/device/register` gets a valid token without `ext.phone_hash`
- **THEN** IAM answers 401 with the error `invalid_token`

#### Scenario: Phone hash of the wrong length
- **WHEN** `ext.phone_hash` does not decode to exactly 16 bytes
- **THEN** the register request fails with 400 `invalid_request`

### Requirement: Phone hash key stays in the identity provider
The HMAC key `PHONE_HASH_KEY` SHALL exist only in the secrets of the identity
provider. IAM SHALL NOT hold it, and SHALL store the hash exactly as the token
gives it. The key SHALL NOT change, because each stored hash depends on it. The
identity provider MUST fail the login when `PHONE_HASH_KEY` is missing or empty,
and it MUST NOT issue a token for the IAM audience.

#### Scenario: Missing or empty phone hash key
- **WHEN** `PHONE_HASH_KEY` is absent from the secrets of the identity provider, or its value is empty
- **THEN** the login fails with an error
- **AND** the identity provider does not issue a token for the IAM audience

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

### Requirement: Only one Action writes the ext claim
The identity provider SHALL write the `ext` claim in exactly one Action. That
Action SHALL write all values in `ext`. Other Actions MUST NOT write `ext` or a
key in `ext`. This rule prevents one Action from replacing the values that
another Action writes.

#### Scenario: Token for the IAM audience
- **WHEN** the identity provider issues an access token for the IAM audience
- **THEN** exactly one Action writes the `ext` claim
- **AND** all values in `ext` come from that Action

#### Scenario: Another Action writes ext
- **WHEN** another Action writes `ext` or a key in `ext`
- **THEN** the identity provider configuration does not meet this contract

## Reference Auth0 Action

The following Auth0 Post Login Action implements the identity provider
requirements in this spec.

The Auth0 tenant MUST set these Auth0 settings:

- In Auth0 Dashboard > Authentication > Passwordless > SMS > Settings, set **OTP Expiry** and **OTP Length**. A custom phone provider only sends the code. It does not change the OTP expiry or the OTP length. Do not enable **Disable Sign Ups**, because Auth0 creates the user record at the first successful OTP login.
- In Auth0 Dashboard > Security > Attack Protection > Suspicious IP Throttling, enable **Limit high-velocity traffic targeting too many accounts**.
- In Auth0 Dashboard > Security > Attack Protection > Brute-force Protection, keep it on. Enable **Block Brute-force Logins**. Keep **Account Lockout** off, because the unblock email does not apply to SMS passwordless users.
- In Auth0 Dashboard > Security > Attack Protection > Bot Detection, enable **Risk Assessment**. In **Response**, set **Enforce CAPTCHA for passwordless flows** to **When Risky** or **Always**, and select a CAPTCHA provider. Without a response setting, Bot Detection only records logs.
- In Auth0 Dashboard > Security > Multi-factor Auth > Phone, select **SMS Fraud Protection** as the SMS send policy when the Enterprise plan supports it.

When the client calls `/passwordless/start` directly, Auth0 applies a limit of 50 requests per hour for each IP address. The client MUST handle HTTP 429 and MUST NOT retry in a loop. Do not enable **Trust Token Endpoint IP Header** for this flow.

The Action MUST have these Auth0 settings:

- Add the `uuid` package to the dependencies of the Action.
- Add `PHONE_HASH_KEY` to the secrets of the Action.

```js
const crypto = require('crypto');
const { v7: uuidv7 } = require('uuid');

const IAM_AUDIENCE = 'https://xchat-iam';
const APP_METADATA_KEY = 'iam_user_id';

// The pattern matches a UUIDv7 in the canonical text form with the RFC 9562
// variant. The i flag accepts upper case hex digits, as IAM does.
const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// The pattern matches a phone number in E.164 format. Do not change the phone
// number before the hash. A different text format gives a different hash.
const E164_PHONE_PATTERN = /^\+[1-9]\d{1,14}$/;

// This Action is the only writer of the ext access token claim.
// This Action MUST be last in the Login flow Post Login trigger.
// A later setCustomClaim('ext', ...) replaces the whole object.
exports.onExecutePostLogin = async (event, api) => {
  // Add the IAM claims only to tokens for the IAM API audience.
  if (event.resource_server?.identifier !== IAM_AUDIENCE) {
    return;
  }

  // Only accept valid passwordless SMS connections.
  if (event.connection?.strategy !== 'sms') {
    api.access.deny('phone_connection_required');
    return;
  }

  // Reject the login when the server secret is not configured.
  const phoneHashKey = event.secrets?.PHONE_HASH_KEY;
  if (typeof phoneHashKey !== 'string' || phoneHashKey.length === 0) {
    throw new Error('PHONE_HASH_KEY is missing or empty');
  }

  // IAM requires a verified phone number in ext.phone_hash.
  if (!event.user.phone_verified || !event.user.phone_number) {
    api.access.deny('phone_number_not_verified');
    return;
  }

  // Hash only a canonical E.164 number. A different text format gives a
  // different hash.
  const phoneNumber = event.user.phone_number;
  if (!E164_PHONE_PATTERN.test(phoneNumber)) {
    api.access.deny('phone_number_not_e164');
    return;
  }

  // Create one user ID at the first login and keep it for later logins.
  // setAppMetadata does not change event.user.app_metadata immediately. This
  // login uses the local userID in the claim.
  // The SMS passwordless connection invalidates each one-time code after use.
  // Two successful logins for the same phone number cannot run together.
  const stored = event.user.app_metadata?.[APP_METADATA_KEY];
  let userID = stored;

  if (stored === undefined || stored === null) {
    userID = uuidv7();
    api.user.setAppMetadata(APP_METADATA_KEY, userID);
  } else if (typeof stored !== 'string' || !UUID_V7.test(stored)) {
    throw new Error(`${APP_METADATA_KEY} is not a canonical UUIDv7`);
  }

  // The hash is base64(HMAC-SHA256(PHONE_HASH_KEY, phone_e164)[:16]) in standard base64.
  const phoneHash = crypto
    .createHmac('sha256', phoneHashKey)
    .update(phoneNumber, 'utf8')
    .digest()
    .subarray(0, 16)
    .toString('base64');

  api.accessToken.setCustomClaim(
    'ext', 
    {
      token_id: crypto.randomUUID(),
      user_id: userID,
      phone_hash: phoneHash
    },
  );
};
```
