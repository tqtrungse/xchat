/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package logout

// Response is the body of the response after the use case records the revoked
// token.
type Response struct {
	// LogoutURL is the Auth0 logout URL that the client calls after IAM answers.
	LogoutURL string `json:"logout_url"`
}
