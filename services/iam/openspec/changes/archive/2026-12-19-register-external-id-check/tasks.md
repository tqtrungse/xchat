# Tasks

## 1. Register check

- [x] 1.1 Compare `identity.ExternalID` with `storedUser.ExternalID` in `verifyCredentials` with the existing identity checks
- [x] 1.2 Pass `identity` through `lockAndCheck` so the check runs on the locked user row
- [x] 1.3 Update register tests and fixtures for the stored external ID, mismatch rejection, failed-attempt recording, and locked-row change

## 2. Verification

- [x] 2.1 Run `gofmt`, `go test ./internal/application/device/register`, and `go test ./internal/adapter/http/route`
- [x] 2.2 Run `go build ./...` and `go vet ./...` for IAM
- [x] 2.3 Validate the change with `openspec validate register-external-id-check`

## Workflow follow-up

- Archive the change with `openspec archive register-external-id-check` after the merge.
