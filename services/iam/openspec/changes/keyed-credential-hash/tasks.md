# Tasks

## 1. Domain and port

- [x] 1.1 Add `PasswordKeyVersion uint8` to `user.Info` and verify `go build ./...` passes
- [x] 1.2 Change `PasswordHasher` in `register/ports.go` to `Hash(credential) ([]byte, uint8, error)` and `Verify(credential, hash []byte, version uint8) error`; remove `ErrPasswordHasherBusy` and `ErrPasswordTooLong`, add `ErrPasswordKeyUnknown`; run `task iam:mock` and verify the mocks compile

## 2. Keyed hasher

- [x] 2.1 Add the HMAC-SHA256 hasher with a key ring in `internal/infrastructure/crypto` and verify unit tests cover the current version, an old version, an unknown version, a wrong credential, and the constant-time comparison call
- [x] 2.2 Remove `bcrypt.go` and its tests, run `task iam:tidy`, and verify `go build ./...` and `go vet ./...` pass

## 3. Register use case

- [x] 3.1 Use the new port in `createUserAndDevice` and `verifyCredentials`, and compute the hash of a new user inside its transaction; map `ErrPasswordMismatch` to `ErrRequestInvalid` and `ErrPasswordKeyUnknown` to `ErrInternal`; verify with gomock tests of both paths
- [x] 3.2 Move `verifyCredentials` into the transaction of the existing-user path, after the locking read, and run it on the locked row; remove the comparison of username, hash, and phone hash in `lockAndCheck`; verify with gomock (`InOrder`) that the locking read comes before the check, and that no test path gives `ErrBusy` for changed credentials
- [x] 3.3 Keep the non-locking first read, and add a comment there that a locking read of a missing user row takes a gap lock and makes new users deadlock; verify the comment with review
- [x] 3.4 Replace `sha256.Size` in `verifyInput` with a `credentialSize` constant of 32, change its comment to the Argon2id credential, and verify the existing length tests pass

## 4. Persistence

- [x] 4.1 Change `database/schemas/users.schema`: `password_hash` to `binary(32)` with a length check, add `password_key_version tinyint unsigned NOT NULL`; verify `task iam:dbmigrate` applies it on the local database after the tables are emptied
- [x] 4.2 Read and write `password_key_version` in `internal/infrastructure/mysql/user` and verify the sqlmock tests expect the new column

## 5. Configuration and start

- [x] 5.1 Load the key ring from the secret in `PASSWORD_PEPPER_SECRET_ID`, and `PASSWORD_PEPPER_CURRENT`, in `cmd/bootstrap` before the database opens; verify tests for a short key, a duplicate version, a bad base64 value, and a missing current version, and verify that no error text contains a key value
- [x] 5.2 Add the two keys with comments and empty values to `cmd/.template.env`; make `scripts/local/iam.sh` create a local pepper in the local secret store (moto) when the secret does not exist; verify `task iam:run` starts IAM locally
- [x] 5.3 Change the `infrastructure/crypto` line of `CLAUDE.md` from bcrypt to the keyed hasher and verify no other document names bcrypt for IAM (`grep -rn bcrypt` outside Go files)

## 6. Integration

- [x] 6.1 Run `task iam:all` and `task iam:check:isolated` and verify both pass
- [x] 6.2 Run IAM locally, register a new user, register a second device with the same password, and verify both requests give 201; verify a wrong password gives 400 `invalid_request`

## Workflow follow-up

- Confirm Decision 5 of design.md (no production users) before the migration.
- Archive the change with `openspec archive keyed-credential-hash` after the merge.
