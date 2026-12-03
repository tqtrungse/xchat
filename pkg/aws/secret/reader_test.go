/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package secret

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/stretchr/testify/require"
)

const testSecretID = "test/secret"

// TestMain makes the default AWS config independent of the developer. New reads
// the shared AWS files and AWS_PROFILE. A profile that does not exist makes New
// fail.
func TestMain(m *testing.M) {
	directory, err := os.MkdirTemp("", "aws-secret-test")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("AWS_CONFIG_FILE", filepath.Join(directory, "config"))
	_ = os.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(directory, "credentials"))
	_ = os.Unsetenv("AWS_PROFILE")

	code := m.Run()
	_ = os.RemoveAll(directory)
	os.Exit(code)
}

// secretsManagerResponse is the answer of the test server to GetSecretValue.
type secretsManagerResponse struct {
	status    int
	errorType string
	body      map[string]any
}

// newTestReader gives a Reader whose client sends each request to a local
// server. The server checks that the request is GetSecretValue for
// testSecretID, and then writes response.
func newTestReader(t *testing.T, response secretsManagerResponse) *Reader {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestBody, err := io.ReadAll(request.Body)
		if !assertNoError(t, err) {
			return
		}

		var input struct {
			SecretID string `json:"SecretId"`
		}
		if !assertNoError(t, json.Unmarshal(requestBody, &input)) {
			return
		}
		if request.Header.Get("X-Amz-Target") != "secretsmanager.GetSecretValue" || input.SecretID != testSecretID {
			t.Errorf(
				"unexpected request: target %q, secret ID %q",
				request.Header.Get("X-Amz-Target"),
				input.SecretID,
			)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}

		writer.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if len(response.errorType) != 0 {
			writer.Header().Set("X-Amzn-ErrorType", response.errorType)
		}
		writer.WriteHeader(response.status)
		_ = json.NewEncoder(writer).Encode(response.body)
	}))
	t.Cleanup(server.Close)

	reader, err := New(t.Context(), func(options *secretsmanager.Options) {
		options.Region = "us-east-1"
		options.BaseEndpoint = aws.String(server.URL)
		options.Credentials = credentials.NewStaticCredentialsProvider("test", "test", "")
		options.RetryMaxAttempts = 1
	})
	require.NoError(t, err)
	return reader
}

// assertNoError reports err from the server goroutine. require.NoError must not
// run there, because it calls t.FailNow.
func assertNoError(t *testing.T, err error) bool {
	if err != nil {
		t.Errorf("test server: %v", err)
		return false
	}
	return true
}

func TestReaderReadGivesTheStringValue(t *testing.T) {
	t.Parallel()

	reader := newTestReader(t, secretsManagerResponse{
		status: http.StatusOK,
		body: map[string]any{
			"Name":         testSecretID,
			"SecretString": "1:secret-value",
		},
	})

	value, err := reader.Read(t.Context(), testSecretID)
	require.NoError(t, err)
	require.Equal(t, "1:secret-value", value)
}

func TestReaderReadRejectsABinarySecret(t *testing.T) {
	t.Parallel()

	// SecretBinary is base64 in the JSON body. The value is "binary-secret".
	reader := newTestReader(t, secretsManagerResponse{
		status: http.StatusOK,
		body: map[string]any{
			"Name":         testSecretID,
			"SecretBinary": "YmluYXJ5LXNlY3JldA==",
		},
	})

	value, err := reader.Read(t.Context(), testSecretID)
	require.ErrorContains(t, err, "has no string value")
	require.Empty(t, value)
	require.NotContains(t, err.Error(), "binary-secret", "an error must not contain the value")
	require.NotContains(t, err.Error(), "YmluYXJ5LXNlY3JldA==", "an error must not contain the value")
}

func TestReaderReadGivesTheServiceError(t *testing.T) {
	t.Parallel()

	reader := newTestReader(t, secretsManagerResponse{
		status:    http.StatusBadRequest,
		errorType: "ResourceNotFoundException",
		body: map[string]any{
			"__type":  "ResourceNotFoundException",
			"message": "Secrets Manager can't find the specified secret.",
		},
	})

	value, err := reader.Read(t.Context(), testSecretID)
	require.Empty(t, value)
	require.ErrorContains(t, err, testSecretID)

	var notFound *types.ResourceNotFoundException
	require.ErrorAs(t, err, &notFound, "the caller must see the error of the service")
}

func TestReaderReadWithoutClient(t *testing.T) {
	t.Parallel()

	for _, reader := range []*Reader{nil, {}} {
		value, err := reader.Read(t.Context(), testSecretID)
		require.Error(t, err)
		require.Empty(t, value)
	}
}
