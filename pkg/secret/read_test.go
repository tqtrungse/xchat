/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package secret

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeReader struct {
	value  string
	err    error
	gotID  string
	called bool
}

func (r *fakeReader) Read(_ context.Context, secretID string) (string, error) {
	r.called = true
	r.gotID = secretID
	return r.value, r.err
}

// blockingReader waits until Read cancels its context.
type blockingReader struct{}

func (blockingReader) Read(ctx context.Context, _ string) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func TestRead(t *testing.T) {
	t.Parallel()

	t.Run("valid secret", func(t *testing.T) {
		t.Parallel()

		reader := &fakeReader{value: "value"}
		value, err := Read(t.Context(), reader, "  my/secret  ", time.Second)
		require.NoError(t, err)
		require.Equal(t, "value", value)
		require.True(t, reader.called)
		require.Equal(t, "my/secret", reader.gotID)
	})

	t.Run("empty secret ID", func(t *testing.T) {
		t.Parallel()

		reader := &fakeReader{}
		value, err := Read(t.Context(), reader, "   ", time.Second)
		require.ErrorContains(t, err, "secret ID is required")
		require.Empty(t, value)
		require.False(t, reader.called, "the reader must not run without an ID")
	})

	t.Run("reader error", func(t *testing.T) {
		t.Parallel()

		cause := errors.New("access denied")
		reader := &fakeReader{err: cause}
		value, err := Read(t.Context(), reader, "my/secret", time.Second)
		require.ErrorIs(t, err, cause)
		require.ErrorContains(t, err, "my/secret")
		require.Empty(t, value)
	})

	t.Run("timeout", func(t *testing.T) {
		t.Parallel()

		value, err := Read(t.Context(), blockingReader{}, "my/secret", time.Millisecond)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Empty(t, value)
	})
}

func TestReadRejectsNilReader(t *testing.T) {
	t.Parallel()

	value, err := Read(t.Context(), nil, "my/secret", time.Second)
	require.ErrorContains(t, err, "secret reader is nil")
	require.Empty(t, value)
}
