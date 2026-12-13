/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// secretsAuthorization is a fake AWS SigV4 header. moto does not check the
// signature, but it reads the access key and the region from the header. The
// access key and the region must be the values of the IAM container, or IAM
// looks in another account or region and does not find the secrets.
const secretsAuthorization = "AWS4-HMAC-SHA256 Credential=local/20260101/us-east-1/secretsmanager/aws4_request, SignedHeaders=host, Signature=0"

// errSecretNotFound tells that the secret store has no secret with the name.
var errSecretNotFound = errors.New("secret not found")

// runSecrets creates the ticket signing key ring and the password pepper key
// ring of IAM, if they do not exist. Each key ring has one random key of
// version 1, in the format of scripts/local/iam.sh.
func runSecrets(args []string) error {
	flags := flag.NewFlagSet("secrets", flag.ContinueOnError)
	endpoint := flags.String("endpoint", "http://secrets:5000", "URL of the local AWS Secrets Manager")
	ticketSecretID := flags.String("ticket-secret-id", "xchat/iam/loadtest/ticket-signing-keys", "TICKET_SIGNING_SECRET_ID of IAM")
	pepperSecretID := flags.String("pepper-secret-id", "xchat/iam/loadtest/password-peppers", "PASSWORD_PEPPER_SECRET_ID of IAM")
	err := flags.Parse(args)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 5 * time.Second}

	for _, secretID := range []string{*ticketSecretID, *pepperSecretID} {
		err = createSecretIfAbsent(ctx, client, *endpoint, secretID, newKeyRing)
		if err != nil {
			return err
		}
	}
	return nil
}

// newKeyRing gives a key ring with one random key of 32 bytes. An Ed25519 seed
// and a password pepper both have this size.
func newKeyRing() (string, error) {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	if err != nil {
		return "", err
	}
	return "1:" + base64.StdEncoding.EncodeToString(key), nil
}

// createSecretIfAbsent creates the secret with a value from newValue. It does
// not change a secret that exists, so a running IAM keeps its keys.
func createSecretIfAbsent(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	secretID string,
	newValue func() (string, error),
) error {
	err := callSecretsManager(ctx, client, endpoint, "DescribeSecret", map[string]string{"SecretId": secretID})
	if err == nil {
		return nil
	}
	if !errors.Is(err, errSecretNotFound) {
		return fmt.Errorf("describe secret %s: %w", secretID, err)
	}

	value, err := newValue()
	if err != nil {
		return err
	}
	err = callSecretsManager(ctx, client, endpoint, "CreateSecret", map[string]string{
		"Name":         secretID,
		"SecretString": value,
	})
	if err != nil {
		return fmt.Errorf("create secret %s: %w", secretID, err)
	}
	return nil
}

// callSecretsManager sends one request in the AWS JSON 1.1 protocol. It
// returns errSecretNotFound for ResourceNotFoundException.
func callSecretsManager(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	action string,
	input map[string]string,
) error {
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(endpoint, "/")+"/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-amz-json-1.1")
	request.Header.Set("X-Amz-Target", "secretsmanager."+action)
	request.Header.Set("Authorization", secretsAuthorization)

	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()

	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return err
	}
	if response.StatusCode == http.StatusOK {
		return nil
	}
	if bytes.Contains(responseBody, []byte("ResourceNotFoundException")) {
		return errSecretNotFound
	}
	return fmt.Errorf("%s: status %d: %s", action, response.StatusCode, responseBody)
}
