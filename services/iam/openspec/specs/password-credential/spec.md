# password-credential Specification

## Purpose

Defines how a client turns the password of the user into the `password` field of
the register request, and how IAM stores and checks that value.

## Requirements

### Requirement: Client derivation of the credential
The client SHALL send a 32-byte credential, never the password. The client SHALL
derive it with this formula, with these exact parameters:

```
pw    = UTF-8(NFC(password))
salt  = SHA-256("xchat/iam/password/v1" || 0x00 || username)[:16]
cred  = Argon2id(pw, salt, t=3, m=65536 KiB, p=1, outLen=32)
field = base64(cred)            // standard base64, the "password" JSON field
```

#### Scenario: Same password on two devices
- **WHEN** the user types the same password and username on a second device
- **THEN** the second device derives the same credential without data from the first device

#### Scenario: Password with Vietnamese characters
- **WHEN** one keyboard gives the precomposed form of "ậ" and another keyboard gives the decomposed form
- **THEN** NFC gives the same bytes, and both devices derive the same credential

### Requirement: Salt from the domain and the username
The salt SHALL be the first 16 bytes of SHA-256 over the label
`xchat/iam/password/v1`, one zero byte, and the username in its canonical form.
The salt is not a secret. The label separates this credential from any other value
that a client derives from the same password.

#### Scenario: Same password, two users
- **WHEN** two users have the same password
- **THEN** their salts differ, so their credentials differ

#### Scenario: Another key from the same password
- **WHEN** a later feature derives a backup key from the password
- **THEN** it uses another label, so the backup key never equals the credential

### Requirement: Fixed parameters and versions
Each client SHALL use the parameters of version `v1`. A change of a parameter or of
the label changes each credential. Such a change SHALL come with a migration in
which the client sends the old and the new credential one time.

#### Scenario: Client uses other parameters
- **WHEN** a client derives the credential with `t=2`
- **THEN** the credential does not match, and IAM answers 400 `invalid_request`

### Requirement: Test vectors
Each client SHALL reproduce each `v1` test vector byte for byte before release.

#### Scenario: v1 test vectors
- **WHEN** a client derives the credential for each row of the table
- **THEN** it gets the salt and the credential of that row

The password bytes are UTF-8 before NFC. Rows 2 and 3 are the same text in the
precomposed and the decomposed form, so they give the same credential.

| # | Password (UTF-8 hex) | Username | Salt (hex) | Credential (hex) |
|---|---|---|---|---|
| 1 | `636f727265637420686f727365206261747465727920737461706c65` ("correct horse battery staple") | `alice` | `dd13340331db91244900de528f13e009` | `ad1e41ee4d6df8a7717bc19761a6bd8f4972d372198b8156b0fd7a19178d2475` |
| 2 | `6de1baad746b68e1baa975313233` ("mậtkhẩu123", NFC) | `bob.nguyen` | `7589c09a691cd5e5f086c0746e237ebd` | `70b321e6b034cc1ffc3da0dbc4c5eb786fd7a87c156f38241cdfb23544e63a20` |
| 3 | `6d61cca3cc82746b6861cc82cc8975313233` ("mậtkhẩu123", NFD) | `bob.nguyen` | `7589c09a691cd5e5f086c0746e237ebd` | `70b321e6b034cc1ffc3da0dbc4c5eb786fd7a87c156f38241cdfb23544e63a20` |
| 4 | `504073737730726421` ("P@ssw0rd!") | `a_b-c.9` | `15b1b290a08706fd3ea021c69c8662b7` | `4bd3d8f9522d8e1210eaead2adba7f5002e9ea4a65f8efa39c8952f80e8e0913` |

#### Scenario: New client platform
- **WHEN** a team adds a client for a new platform
- **THEN** the client reproduces each row of the table byte for byte

#### Scenario: Keyboard gives the decomposed form
- **WHEN** the client gets the password of row 3
- **THEN** it derives the credential of row 2

### Requirement: Credential length
IAM SHALL accept only a credential of exactly 32 bytes.

#### Scenario: Value of another length
- **WHEN** the `password` field decodes to 20 bytes
- **THEN** IAM answers 400 `invalid_request`

### Requirement: Credential storage
IAM SHALL store only a salted, slow one-way hash of the credential. IAM SHALL NOT
store or log the credential. IAM clears the request buffer of the credential after
the request.

#### Scenario: Database dump
- **WHEN** an attacker gets a copy of the users table
- **THEN** the attacker must run Argon2id and the slow server hash for each password guess

### Requirement: Bounded hash work
IAM SHALL limit the number of credential hash operations that run at the same
time. A request that waits for a free slot past its deadline SHALL get 503 `busy`.

#### Scenario: Many register requests at the same time
- **WHEN** more requests need the hash than the limit allows
- **THEN** each extra request waits, and gets 503 `busy` with `Retry-After: 1` if its deadline ends first

### Requirement: Credential alone is not sufficient
IAM SHALL require a valid token of the user together with the credential. The
credential is equal to a password for IAM, so a person who reads it in transit or
in a client log can use it. The token needs the one-time code of the phone, and
this limits that risk.

#### Scenario: Leaked credential without a token
- **WHEN** an attacker has the credential but no token of the user
- **THEN** IAM rejects each request of the attacker with 401
