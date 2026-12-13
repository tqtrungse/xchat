/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeTicketServer answers as IAM does: 401 for a forged token, 200 with a
// ticket for the first burst requests, and 429 after that.
func fakeTicketServer(burst int, validToken string) http.Handler {
	requests := 0
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+validToken {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		requests++
		if requests > burst {
			writer.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = writer.Write([]byte(`{"ticket":"dGlja2V0"}`))
	})
}

func TestSmokePassesForACorrectSetup(t *testing.T) {
	const token = "header.payload.signature"
	server := httptest.NewServer(fakeTicketServer(20, token))
	defer server.Close()

	target := vegetaTarget{
		Method: http.MethodPost,
		URL:    server.URL,
		Header: map[string][]string{"Authorization": {"Bearer " + token}},
		Body:   []byte(`{"device_id":"1"}`),
	}
	if err := smoke(server.Client(), target, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestSmokeFailsWithoutRateLimit(t *testing.T) {
	const token = "header.payload.signature"
	// The burst is larger than all smoke requests, so the limit never applies.
	server := httptest.NewServer(fakeTicketServer(1000, token))
	defer server.Close()

	target := vegetaTarget{
		Method: http.MethodPost,
		URL:    server.URL,
		Header: map[string][]string{"Authorization": {"Bearer " + token}},
	}
	err := smoke(server.Client(), target, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("want a rate limit error, got %v", err)
	}
}

func TestForgeSignatureKeepsTheOriginal(t *testing.T) {
	target := vegetaTarget{
		Header: map[string][]string{
			"Authorization": {"Bearer aaa.bbb.ccc"},
			"Content-Type":  {"application/json"},
		},
	}

	forged, err := forgeSignature(target)
	if err != nil {
		t.Fatal(err)
	}
	if got := forged.Header["Authorization"][0]; got != "Bearer aaa.bbb.AAA" {
		t.Fatalf("forged header is %q", got)
	}
	if got := target.Header["Authorization"][0]; got != "Bearer aaa.bbb.ccc" {
		t.Fatalf("forgeSignature changed the original target: %q", got)
	}
}
