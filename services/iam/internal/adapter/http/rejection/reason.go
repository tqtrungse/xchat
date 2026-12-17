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
	RateLimit
	// RateLimitCapacity counts requests that a full limiter table rejects. It
	// is a server problem, not a user quota, so it has its own label: an alert
	// must not mix it with RateLimit.
	RateLimitCapacity
	// InFlightLimit counts requests that found no free slot of the server in
	// time. It shows an overload of the instance, not a fault of the client.
	InFlightLimit

	numReasons
)

var names = [numReasons]string{
	AuthHeader:        "iam_auth_header",
	AuthToken:         "iam_auth_token",
	RequestBody:       "iam_request_body",
	ResponseWrite:     "iam_response_write",
	RateLimit:         "iam_rate_limit",
	RateLimitCapacity: "iam_rate_limit_capacity",
	InFlightLimit:     "iam_in_flight_limit",
}

// Names returns the stable labels indexed by Reason. The slice shares its array
// with the package, and reject.New keeps it. The caller must not change the
// slice.
func Names() []string {
	return names[:]
}
