/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeSecretStore answers DescribeSecret and CreateSecret as moto does.
type fakeSecretStore struct {
	mu          sync.Mutex
	valueByName map[string]string
	creates     int
}

func (s *fakeSecretStore) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var input map[string]string
	body, _ := io.ReadAll(request.Body)
	_ = json.Unmarshal(body, &input)

	switch request.Header.Get("X-Amz-Target") {
	case "secretsmanager.DescribeSecret":
		if _, exists := s.valueByName[input["SecretId"]]; !exists {
			writer.WriteHeader(http.StatusBadRequest)
			_, _ = writer.Write([]byte(`{"__type":"ResourceNotFoundException","message":"Secrets Manager can't find the specified secret."}`))
			return
		}
		_, _ = writer.Write([]byte(`{}`))
	case "secretsmanager.CreateSecret":
		s.valueByName[input["Name"]] = input["SecretString"]
		s.creates++
		_, _ = writer.Write([]byte(`{}`))
	default:
		writer.WriteHeader(http.StatusBadRequest)
	}
}

func TestCreateSecretIfAbsentCreatesOnlyOnce(t *testing.T) {
	store := &fakeSecretStore{valueByName: make(map[string]string)}
	server := httptest.NewServer(store)
	defer server.Close()

	for range 2 {
		err := createSecretIfAbsent(context.Background(), server.Client(), server.URL, "xchat/iam/loadtest/ticket-signing-keys", newKeyRing)
		if err != nil {
			t.Fatal(err)
		}
	}

	if store.creates != 1 {
		t.Fatalf("want one create, got %d", store.creates)
	}
	// IAM parses the key ring as version:base64 with a key of 32 bytes.
	value := store.valueByName["xchat/iam/loadtest/ticket-signing-keys"]
	version, encodedKey, found := strings.Cut(value, ":")
	if !found || version != "1" {
		t.Fatalf("key ring %q must start with version 1", value)
	}
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != 32 {
		t.Fatalf("key ring %q must hold a key of 32 bytes in base64", value)
	}
}

func TestCallSecretsManagerReportsOtherErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusInternalServerError)
		_, _ = writer.Write([]byte(`{"__type":"InternalServiceError"}`))
	}))
	defer server.Close()

	err := createSecretIfAbsent(context.Background(), server.Client(), server.URL, "name", newKeyRing)
	if err == nil || !strings.Contains(err.Error(), "InternalServiceError") {
		t.Fatalf("want the error of the store, got %v", err)
	}
}
