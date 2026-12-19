# Spec Delta

## MODIFIED Requirements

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
