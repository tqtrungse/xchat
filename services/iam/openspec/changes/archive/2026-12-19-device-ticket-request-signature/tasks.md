# Tasks

## 1. Shared signing message

- [x] 1.1 Add `ticket.RequestSigningMessage`, `ticket.VerifyRequestSignature`, and the signature size and timestamp skew constants in `services/internal/shared/ticket/request.go`; verify the message is `token_id(16) || device_id(8, LE) || timestamp(8, LE)`

## 2. Ticket request and verification

- [x] 2.1 Add `timestamp` and `signature` to `issueticket.Request` and regenerate `payload_easyjson.go`
- [x] 2.2 Verify the timestamp and signature length in `issueticket.Usecase`, then call `ticket.VerifyRequestSignature`; keep the existing check order for ownership, revocation, and state
- [x] 2.3 Update route and use case tests for the new request fields, bad signatures, bad timestamps, and invalid stored identity keys

## 3. Verification

- [x] 3.1 Run `gofmt`, `go test ./internal/application/device/issueticket ./internal/adapter/http/route`, and `go test ./...` for the shared ticket package
- [x] 3.2 Run `go build ./...` and `go vet ./...` for IAM and the shared module
- [x] 3.3 Validate the change with `openspec validate device-ticket-request-signature`

## Workflow follow-up

- Archive the change with `openspec archive device-ticket-request-signature` after the merge.
