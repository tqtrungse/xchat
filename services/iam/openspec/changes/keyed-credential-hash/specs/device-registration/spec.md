# Spec Delta

## ADDED Requirements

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

## REMOVED Requirements

### Requirement: Concurrent change of credentials
**Reason**: IAM now checks the credentials on the locked user row inside the
transaction, so the stored credentials cannot change between the check and the
insert. The second comparison and its 503 `busy` answer are not necessary.
**Migration**: No client change. A client still handles 503 `busy` for the other
temporary failures.
