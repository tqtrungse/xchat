/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSignTokenHasTheClaimsOfIAM(t *testing.T) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	user := newSeedUser(7)
	config := seedConfig{
		issuer:   "http://127.0.0.1:8899/",
		audience: "iam-loadtest",
		tokenTTL: time.Hour,
	}
	now := time.Unix(1_800_000_000, 0)

	tokens, err := signTokens(issuerKey, []seedUser{user}, config, now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tokens[0], ".")
	if len(parts) != 3 {
		t.Fatalf("want 3 token parts, got %d", len(parts))
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err = rsa.VerifyPKCS1v15(&issuerKey.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("signature: %v", err)
	}

	var header map[string]string
	decodeSegment(t, parts[0], &header)
	if header["alg"] != "RS256" || header["kid"] != issuerKeyID {
		t.Fatalf("header %v must have alg RS256 and kid %s", header, issuerKeyID)
	}

	// IAM reads phone_hash as standard base64 and user_id as the canonical text
	// form of a UUIDv7.
	var claims map[string]any
	decodeSegment(t, parts[1], &claims)
	extension, isObject := claims["ext"].(map[string]any)
	if !isObject {
		t.Fatalf("claims %v have no ext object", claims)
	}
	if extension["user_id"] != formatUUID(user.userID) {
		t.Fatalf("ext.user_id is %v, want %s", extension["user_id"], formatUUID(user.userID))
	}
	if extension["phone_hash"] != base64.StdEncoding.EncodeToString(user.phoneHash) {
		t.Fatalf("ext.phone_hash is %v", extension["phone_hash"])
	}
	if claims["iss"] != config.issuer || claims["aud"] != config.audience || claims["sub"] != user.externalID {
		t.Fatalf("iss, aud, or sub is wrong: %v", claims)
	}
	if claims["exp"] != float64(now.Add(time.Hour).Unix()) {
		t.Fatalf("exp is %v", claims["exp"])
	}
}

func TestSeedUsersAreUnique(t *testing.T) {
	const userCount = 2000
	seen := make(map[string]int)
	for idx := range userCount {
		user := newSeedUser(idx)
		for _, value := range []string{
			"user:" + string(user.userID[:]),
			"phone:" + string(user.phoneHash),
			"peer:" + string(user.peerPub),
			"identity:" + string(user.identityPub),
			"username:" + user.username,
		} {
			if previous, exists := seen[value]; exists {
				t.Fatalf("users %d and %d have the same %q", previous, idx, strings.SplitN(value, ":", 2)[0])
			}
			seen[value] = idx
		}
		if len(user.phoneHash) != 16 || len(user.peerPub) != 32 || len(user.identityPub) != 32 {
			t.Fatalf("user %d has a wrong key length", idx)
		}
	}
}

func TestSeedUserIDIsUUIDv7(t *testing.T) {
	for _, idx := range []int{
		0,
		1,
		math.MaxUint32,
	} {
		userID := seedUserID(idx)
		if version := userID[6] >> 4; version != 7 {
			t.Fatalf("user %d: version is %d, want 7", idx, version)
		}
		if variant := userID[8] >> 6; variant != 0b10 {
			t.Fatalf("user %d: variant is %b, want 10", idx, variant)
		}
		if millis := uint64(binary.BigEndian.Uint16(userID[:2]))<<32 | uint64(binary.BigEndian.Uint32(userID[2:6])); millis != seedUserIDMillis {
			t.Fatalf("user %d: timestamp is %d, want %d", idx, millis, seedUserIDMillis)
		}
		if seedUserID(idx) != userID {
			t.Fatalf("user %d: two calls give different IDs", idx)
		}
	}
}

func TestFormatUUID(t *testing.T) {
	uuid := [16]byte{
		0x01, 0x93, 0xc8, 0xa0, 0x6f, 0x2e, 0x7a, 0x3b,
		0x9c, 0x4d, 0x5e, 0x6f, 0x7a, 0x8b, 0x9c, 0x0d,
	}
	if got := formatUUID(uuid); got != "0193c8a0-6f2e-7a3b-9c4d-5e6f7a8b9c0d" {
		t.Fatalf("formatUUID gives %s", got)
	}
}

func TestSeedIdentityKeyIsAnEd25519Key(t *testing.T) {
	// IAM rejects a ticket for an identity key that is not an Ed25519 point.
	// ed25519.Verify returns false for such a key, so a good signature proves
	// that the key decodes.
	for idx := range 100 {
		user := newSeedUser(idx)
		privateKey := ed25519.NewKeyFromSeed(derivedBytes("identity", idx, ed25519.SeedSize))
		message := []byte("ticket")
		if !ed25519.Verify(user.identityPub, message, ed25519.Sign(privateKey, message)) {
			t.Fatalf("user %d has an identity key that is not a valid Ed25519 key", idx)
		}
	}
}

func TestWriteSeedSQLWritesEachRow(t *testing.T) {
	// 2 full batches and one short batch for each table.
	users := make([]seedUser, 2*seedBatchRows+3)
	for idx := range users {
		users[idx] = newSeedUser(idx)
	}

	var output bytes.Buffer
	if err := writeSeedSQL(&output, users); err != nil {
		t.Fatal(err)
	}
	sql := output.String()

	if !strings.HasPrefix(sql, "DELETE FROM devices;\nDELETE FROM users;\n") {
		t.Fatal("the script must delete the devices before the users, because of the foreign key")
	}
	if got := strings.Count(sql, "INSERT INTO users"); got != 3 {
		t.Fatalf("want 3 user statements, got %d", got)
	}
	if got := strings.Count(sql, "INSERT INTO devices"); got != 3 {
		t.Fatalf("want 3 device statements, got %d", got)
	}
	if strings.Index(sql, "INSERT INTO devices") < strings.LastIndex(sql, "INSERT INTO users") {
		t.Fatal("the users must exist before the devices, because of the foreign key")
	}
	last := users[len(users)-1]
	wantRow := "(" + strconv.FormatUint(last.deviceID, 10) + ",X'" + hex.EncodeToString(last.userID[:]) + "','loadtest',1,X'"
	if !strings.Contains(sql, wantRow) {
		t.Fatalf("the script has no row for the last device: %s", wantRow)
	}
	wantUserRow := "(X'" + hex.EncodeToString(last.userID[:]) + "','" + last.externalID + "'"
	if !strings.Contains(sql, wantUserRow) {
		t.Fatalf("the script has no row for the last user: %s", wantUserRow)
	}
}

func TestWriteTargetsGivesOneRequestForEachUser(t *testing.T) {
	users := []seedUser{
		newSeedUser(0),
		newSeedUser(1),
	}
	tokens := []string{
		"token-0",
		"token-1",
	}

	var output bytes.Buffer
	if err := writeTargets(&output, users, tokens, "https://iam:2008/api/device/ticket"); err != nil {
		t.Fatal(err)
	}

	scanner := bufio.NewScanner(&output)
	idx := 0
	for scanner.Scan() {
		var target vegetaTarget
		if err := json.Unmarshal(scanner.Bytes(), &target); err != nil {
			t.Fatal(err)
		}
		if target.Method != "POST" || target.URL != "https://iam:2008/api/device/ticket" {
			t.Fatalf("target %d: method or URL is wrong: %s %s", idx, target.Method, target.URL)
		}
		if got := target.Header["Authorization"]; len(got) != 1 || got[0] != "Bearer "+tokens[idx] {
			t.Fatalf("target %d: Authorization is %v", idx, got)
		}
		var body ticketRequest
		if err := json.Unmarshal(target.Body, &body); err != nil {
			t.Fatal(err)
		}
		if body.DeviceID != strconv.FormatUint(users[idx].deviceID, 10) {
			t.Fatalf("target %d: device_id is %s", idx, body.DeviceID)
		}
		idx++
	}
	if idx != len(users) {
		t.Fatalf("want %d targets, got %d", len(users), idx)
	}
}

func decodeSegment(t *testing.T, segment string, value any) {
	t.Helper()

	content, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(content, value); err != nil {
		t.Fatal(err)
	}
}
