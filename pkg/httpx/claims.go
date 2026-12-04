/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package httpx

import "github.com/gin-gonic/gin"

type contextKey uint8

const (
	claimsContextKey contextKey = iota
	realmContextKey
)

// SetClaims attaches the claims of the verified token to the request. The
// authentication middleware calls it.
func SetClaims[T any](c *gin.Context, claims T) {
	c.Set(claimsContextKey, claims)
}

// ClaimsFromContext gives the claims that the authentication middleware
// attached to the request. T must be the type that SetClaims got. The second
// result is false if the middleware did not run, or if the claims have another
// type.
//
// Do not read the claims with c.Value. For a key that is not a string, c.Value
// reads the context of the request, and not the values of c.Set.
func ClaimsFromContext[T any](c *gin.Context) (T, bool) {
	value, exists := c.Get(claimsContextKey)
	if !exists {
		var zero T
		return zero, false
	}
	claims, exists := value.(T)
	return claims, exists
}
