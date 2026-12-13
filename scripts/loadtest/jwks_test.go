/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestJWKSHandlerServesThePublicKey(t *testing.T) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newJWKSHandler(&issuerKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/jwks.json", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("want status 200, got %d", recorder.Code)
	}

	var keySet jwkSet
	if err = json.Unmarshal(recorder.Body.Bytes(), &keySet); err != nil {
		t.Fatal(err)
	}
	if len(keySet.Keys) != 1 {
		t.Fatalf("want one key, got %d", len(keySet.Keys))
	}
	key := keySet.Keys[0]
	if key.KeyID != issuerKeyID || key.Algorithm != "RS256" || key.KeyType != "RSA" {
		t.Fatalf("key header is wrong: %+v", key)
	}

	// The key must give back the same RSA public key, or IAM rejects each token.
	modulus, err := base64.RawURLEncoding.DecodeString(key.Modulus)
	if err != nil {
		t.Fatal(err)
	}
	exponent, err := base64.RawURLEncoding.DecodeString(key.Exponent)
	if err != nil {
		t.Fatal(err)
	}
	if new(big.Int).SetBytes(modulus).Cmp(issuerKey.N) != 0 {
		t.Fatal("modulus is not the modulus of the key")
	}
	if new(big.Int).SetBytes(exponent).Int64() != int64(issuerKey.E) {
		t.Fatal("exponent is not the exponent of the key")
	}
}
