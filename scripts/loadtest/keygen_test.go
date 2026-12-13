/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestKeygenMakesUsableFiles(t *testing.T) {
	dataDir := t.TempDir()
	if err := keygen(dataDir); err != nil {
		t.Fatal(err)
	}

	if _, err := loadIssuerKey(filepath.Join(dataDir, issuerKeyFile)); err != nil {
		t.Fatalf("issuer key: %v", err)
	}

	cases := []struct {
		kind    string
		wantKey func(any) bool
	}{
		{
			kind: certKindRSA,
			wantKey: func(key any) bool {
				_, isRSA := key.(*rsa.PublicKey)
				return isRSA
			},
		},
		{
			kind: certKindECDSA,
			wantKey: func(key any) bool {
				_, isECDSA := key.(*ecdsa.PublicKey)
				return isECDSA
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.kind, func(t *testing.T) {
			// The pair must load as the TLS server of IAM loads it.
			pair, err := tls.LoadX509KeyPair(
				filepath.Join(dataDir, "tls-"+testCase.kind+".crt"),
				filepath.Join(dataDir, "tls-"+testCase.kind+".key"),
			)
			if err != nil {
				t.Fatal(err)
			}
			certificate, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if !testCase.wantKey(certificate.PublicKey) {
				t.Fatalf("certificate key has type %T", certificate.PublicKey)
			}
			if !slices.Contains(certificate.DNSNames, "iam") {
				t.Fatalf("certificate names %v do not contain iam", certificate.DNSNames)
			}
		})
	}

	content, err := os.ReadFile(filepath.Join(dataDir, hubDescriptorFile))
	if err != nil {
		t.Fatal(err)
	}
	var descriptor hubDescriptor
	if err = json.Unmarshal(content, &descriptor); err != nil {
		t.Fatal(err)
	}
	publicKey, err := base64.StdEncoding.DecodeString(descriptor.PublicKey)
	if err != nil || len(publicKey) != 32 {
		t.Fatalf("hub public key must be 32 bytes in base64, got %q", descriptor.PublicKey)
	}
}

func TestKeygenKeepsExistingFiles(t *testing.T) {
	dataDir := t.TempDir()
	if err := keygen(dataDir); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dataDir, issuerKeyFile)
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	if err = keygen(dataDir); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a second keygen replaced the issuer key, so the old tokens are not valid")
	}
}
