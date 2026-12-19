/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package rejection

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNames(t *testing.T) {
	t.Parallel()

	labels := Names()
	require.Len(t, labels, int(numReasons))
	for idx, label := range labels {
		require.NotEmpty(t, label, "reason %d has no label", idx)
	}
	require.Equal(t, "iam_auth_header", labels[AuthHeader])
	require.Equal(t, "iam_response_write", labels[ResponseWrite])
	require.Equal(t, "iam_issue_ticket_rate_limit", labels[IssueTicketRateLimit])
	require.Equal(t, "iam_issue_ticket_rate_limit_capacity", labels[IssueTicketRateLimitCapacity])
	require.Equal(t, "iam_register_rate_limit", labels[RegisterRateLimit])
	require.Equal(t, "iam_register_rate_limit_capacity", labels[RegisterRateLimitCapacity])
	require.Equal(t, "iam_register_credential", labels[RegisterCredential])
	require.Equal(t, "iam_register_attempts_wait", labels[RegisterAttemptsWait])
}
