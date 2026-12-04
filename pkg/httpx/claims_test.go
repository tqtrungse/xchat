/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package httpx

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type testClaims struct {
	UserID string
}

func TestClaimsFromContext(t *testing.T) {
	t.Parallel()

	t.Run("claims of the same type", func(t *testing.T) {
		t.Parallel()

		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		claims := &testClaims{UserID: "42"}
		SetClaims(c, claims)

		got, exists := ClaimsFromContext[*testClaims](c)
		require.True(t, exists)
		require.Same(t, claims, got)
	})

	t.Run("no claims", func(t *testing.T) {
		t.Parallel()

		c, _ := gin.CreateTestContext(httptest.NewRecorder())

		got, exists := ClaimsFromContext[*testClaims](c)
		require.False(t, exists)
		require.Nil(t, got)
	})

	t.Run("claims of another type", func(t *testing.T) {
		t.Parallel()

		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		SetClaims(c, testClaims{UserID: "42"})

		got, exists := ClaimsFromContext[*testClaims](c)
		require.False(t, exists, "a value is not a pointer to the value")
		require.Nil(t, got)
	})
}
