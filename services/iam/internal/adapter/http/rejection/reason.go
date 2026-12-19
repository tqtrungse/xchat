/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package rejection

type Reason uint8

// Append only; labels are used by metrics, dashboards, and alerts.
const (
	AuthHeader Reason = iota
	AuthToken
	RequestBody
	ResponseWrite
	// IssueTicketRateLimit counts the requests of POST /api/device/ticket that
	// the quota of the user rejects.
	IssueTicketRateLimit
	// IssueTicketRateLimitCapacity counts the requests of POST
	// /api/device/ticket that a full limiter table rejects. It is a server
	// problem, not a user quota, so it has its own label: an alert must not mix
	// it with IssueTicketRateLimit.
	IssueTicketRateLimitCapacity
	// RegisterRateLimit counts the requests of POST /api/device/register that
	// the quota of the user rejects.
	RegisterRateLimit
	// RegisterRateLimitCapacity counts the requests of POST
	// /api/device/register that a full limiter table rejects.
	RegisterRateLimitCapacity
	// RegisterCredential counts the requests of POST /api/device/register with
	// a wrong credential, username, or phone hash. It is apart from
	// RequestBody, so that an alert can find a password guess.
	RegisterCredential
	// RegisterAttemptsWait counts the requests of POST /api/device/register
	// that IAM rejects because the user must wait after failed credential
	// checks.
	RegisterAttemptsWait

	numReasons
)

var names = [numReasons]string{
	AuthHeader:                   "iam_auth_header",
	AuthToken:                    "iam_auth_token",
	RequestBody:                  "iam_request_body",
	ResponseWrite:                "iam_response_write",
	IssueTicketRateLimit:         "iam_issue_ticket_rate_limit",
	IssueTicketRateLimitCapacity: "iam_issue_ticket_rate_limit_capacity",
	RegisterRateLimit:            "iam_register_rate_limit",
	RegisterRateLimitCapacity:    "iam_register_rate_limit_capacity",
	RegisterCredential:           "iam_register_credential",
	RegisterAttemptsWait:         "iam_register_attempts_wait",
}

// Names returns the stable labels indexed by Reason. The slice shares its array
// with the package, and reject.New keeps it. The caller must not change the
// slice.
func Names() []string {
	return names[:]
}
