/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// smokeLimitRequests is more than the burst of 20 of the load test config, so
// the limiter must reject some of these requests.
const smokeLimitRequests = 25

// runSmoke checks that the setup of the load test is correct. Run it on a new
// IAM process, before the load: the user of the check must have a full bucket.
func runSmoke(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("smoke", flag.ContinueOnError)
	dataDir := flags.String("data", ".data", "directory with the vegeta targets")
	err := flags.Parse(args)
	if err != nil {
		return err
	}

	target, err := readFirstTarget(filepath.Join(*dataDir, targetsFile))
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			// IAM uses the self-signed certificate of keygen.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test certificate only
		},
	}
	return smoke(client, target, stdout)
}

// smoke sends a valid request, then requests until the limiter rejects the
// user, and then a request with a forged signature.
func smoke(client *http.Client, target vegetaTarget, stdout io.Writer) error {
	status, body, err := send(client, target)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("valid request: want status 200, got %d: %s", status, body)
	}
	var response struct {
		Ticket []byte `json:"ticket"`
	}
	err = json.Unmarshal(body, &response)
	if err != nil || len(response.Ticket) == 0 {
		return fmt.Errorf("valid request: the response has no ticket: %s", body)
	}
	_, _ = fmt.Fprintln(stdout, "ok: a valid request gets a ticket")

	countByStatus := make(map[int]int)
	for range smokeLimitRequests {
		status, _, err = send(client, target)
		if err != nil {
			return err
		}
		countByStatus[status]++
	}
	if countByStatus[http.StatusTooManyRequests] == 0 ||
		countByStatus[http.StatusOK]+countByStatus[http.StatusTooManyRequests] != smokeLimitRequests {
		return fmt.Errorf("rate limit: want only 200 and some 429, got %v", countByStatus)
	}
	_, _ = fmt.Fprintf(stdout, "ok: the rate limit rejects one user after its burst (%v)\n", countByStatus)

	forged, err := forgeSignature(target)
	if err != nil {
		return err
	}
	status, body, err = send(client, forged)
	if err != nil {
		return err
	}
	if status != http.StatusUnauthorized {
		return fmt.Errorf("forged token: want status 401, got %d: %s", status, body)
	}
	_, _ = fmt.Fprintln(stdout, "ok: a token with a forged signature gets 401")
	return nil
}

// forgeSignature gives a copy of target with a changed signature in its token.
func forgeSignature(target vegetaTarget) (vegetaTarget, error) {
	authorizations := target.Header["Authorization"]
	if len(authorizations) == 0 {
		return vegetaTarget{}, errors.New("the target has no Authorization header")
	}

	token := strings.TrimPrefix(authorizations[0], "Bearer ")
	dot := strings.LastIndexByte(token, '.')
	if dot < 0 || dot == len(token)-1 {
		return vegetaTarget{}, errors.New("the token has no signature")
	}
	// A signature of the same length with other bytes. "A" and "B" are both
	// base64url characters.
	forgedSignature := strings.Repeat("A", len(token)-dot-1)
	if token[dot+1:] == forgedSignature {
		forgedSignature = strings.Repeat("B", len(forgedSignature))
	}

	forged := target
	forged.Header = make(map[string][]string, len(target.Header))
	for name, values := range target.Header {
		forged.Header[name] = values
	}
	forged.Header["Authorization"] = []string{"Bearer " + token[:dot+1] + forgedSignature}
	return forged, nil
}

func send(client *http.Client, target vegetaTarget) (status int, body []byte, err error) {
	request, err := http.NewRequest(target.Method, target.URL, bytes.NewReader(target.Body))
	if err != nil {
		return 0, nil, err
	}
	for name, values := range target.Header {
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}

	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()

	body, err = io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return 0, nil, err
	}
	return response.StatusCode, body, nil
}

func readFirstTarget(path string) (vegetaTarget, error) {
	file, err := os.Open(path)
	if err != nil {
		return vegetaTarget{}, err
	}
	defer func() { _ = file.Close() }()

	reader := bufio.NewReader(file)
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return vegetaTarget{}, err
	}

	var target vegetaTarget
	err = json.Unmarshal(line, &target)
	if err != nil {
		return vegetaTarget{}, fmt.Errorf("parse the first target of %s: %w", path, err)
	}
	return target, nil
}
