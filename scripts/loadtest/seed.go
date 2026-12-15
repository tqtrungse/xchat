/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"bufio"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"
)

const (
	seedSQLFile = "seed.sql"
	targetsFile = "targets.json"

	// issuerKeyID is the "kid" of the issuer key in the JWKS and in each token.
	issuerKeyID = "loadtest-1"

	// The seed device IDs are far from the Snowflake IDs that IAM makes, so a
	// seed row never has the ID of a row that IAM creates.
	firstDeviceID uint64 = 2_000_000_000

	// seedUserIDMillis is the timestamp in each seed user ID: 2020-01-01T00:00:00Z
	// in Unix milliseconds. The identity provider makes UUIDv7 user IDs with
	// the current time, so a seed user ID is far from a real user ID.
	seedUserIDMillis uint64 = 1_577_836_800_000

	// seedBatchRows is the number of rows in one INSERT statement.
	seedBatchRows = 1000
)

// seedConfig holds the flags of the seed command.
type seedConfig struct {
	dataDir   string
	users     int
	issuer    string
	audience  string
	targetURL string
	tokenTTL  time.Duration
}

// seedUser holds the values of one user and its only device.
type seedUser struct {
	userID       [16]byte
	deviceID     uint64
	externalID   string
	username     string
	passwordHash []byte
	phoneHash    []byte
	peerPub      []byte
	identityPub  []byte
}

// tokenClaims has the claims that IAM checks in an access token.
type tokenClaims struct {
	Issuer    string         `json:"iss"`
	Subject   string         `json:"sub"`
	Audience  string         `json:"aud"`
	IssuedAt  int64          `json:"iat"`
	ExpiresAt int64          `json:"exp"`
	Scope     string         `json:"scope"`
	Extension tokenExtension `json:"ext"`
}

// tokenExtension has the private claims of IAM. encoding/json writes
// PhoneHash in standard base64, as the identity provider does.
type tokenExtension struct {
	UserID    string `json:"user_id"`
	PhoneHash []byte `json:"phone_hash"`
}

// vegetaTarget is one request in the JSON target format of vegeta. vegeta
// reads Body as base64, and encoding/json writes a []byte in base64.
type vegetaTarget struct {
	Method string              `json:"method"`
	URL    string              `json:"url"`
	Header map[string][]string `json:"header"`
	Body   []byte              `json:"body"`
}

// ticketRequest is the body of POST /api/device/ticket.
type ticketRequest struct {
	DeviceID string `json:"device_id"`
}

// runSeed writes seed.sql and the vegeta targets for the users.
func runSeed(args []string) error {
	flags := flag.NewFlagSet("seed", flag.ContinueOnError)
	var config seedConfig
	flags.StringVar(&config.dataDir, "data", ".data", "directory with the issuer key and for the output files")
	flags.IntVar(&config.users, "users", 150_000, "number of users, each with one device")
	flags.StringVar(&config.issuer, "issuer", "http://127.0.0.1:8899/", "iss claim; must be HTTP_SERVER_OIDC_ISSUER of IAM")
	flags.StringVar(&config.audience, "audience", "iam-loadtest", "aud claim; must be HTTP_SERVER_OIDC_AUDIENCE of IAM")
	flags.StringVar(&config.targetURL, "url", "https://iam:2008/api/device/ticket", "URL of the ticket endpoint for vegeta")
	flags.DurationVar(&config.tokenTTL, "token-ttl", 6*time.Hour, "lifetime of each access token")
	err := flags.Parse(args)
	if err != nil {
		return err
	}
	if config.users <= 0 || config.users > math.MaxUint32 {
		return fmt.Errorf("-users must be in [1, %d], got %d", uint64(math.MaxUint32), config.users)
	}

	issuerKey, err := loadIssuerKey(filepath.Join(config.dataDir, issuerKeyFile))
	if err != nil {
		return err
	}

	users := make([]seedUser, config.users)
	for idx := range users {
		users[idx] = newSeedUser(idx)
	}

	err = writeFileWith(filepath.Join(config.dataDir, seedSQLFile), func(output io.Writer) error {
		return writeSeedSQL(output, users)
	})
	if err != nil {
		return err
	}

	tokens, err := signTokens(issuerKey, users, config, time.Now())
	if err != nil {
		return err
	}
	return writeFileWith(filepath.Join(config.dataDir, targetsFile), func(output io.Writer) error {
		return writeTargets(output, users, tokens, config.targetURL)
	})
}

// newSeedUser makes the values of user number idx. The values depend only on
// idx, so two runs make the same rows. Each value is different for each idx,
// so the rows satisfy the unique indexes.
//
// The device keys are real public keys. IAM decodes the identity key as an
// Ed25519 point when it signs a ticket, and random bytes are often not a
// valid point.
func newSeedUser(idx int) seedUser {
	identityKey := ed25519.NewKeyFromSeed(derivedBytes("identity", idx, ed25519.SeedSize))
	// NewPrivateKey fails only for a key that is not 32 bytes.
	peerKey, _ := ecdh.X25519().NewPrivateKey(derivedBytes("peer", idx, 32))

	return seedUser{
		userID:       seedUserID(idx),
		deviceID:     firstDeviceID + uint64(idx),
		externalID:   "loadtest|" + strconv.Itoa(idx),
		username:     "lt" + strconv.Itoa(idx),
		passwordHash: derivedBytes("password", idx, 32),
		phoneHash:    derivedBytes("phone", idx, 16),
		peerPub:      peerKey.PublicKey().Bytes(),
		identityPub:  identityKey.Public().(ed25519.PublicKey),
	}
}

// seedUserID makes the UUIDv7 (RFC 9562) of user number idx. The timestamp
// is seedUserIDMillis. The last 4 bytes hold idx, so each idx has a different
// ID. The other random bits come from derivedBytes, so two runs make the same
// ID. idx must be less than 2^32.
func seedUserID(idx int) [16]byte {
	var userID [16]byte
	timestamp := binary.BigEndian.AppendUint64(nil, seedUserIDMillis)
	copy(userID[:6], timestamp[2:])
	copy(userID[6:12], derivedBytes("user", idx, 6))
	binary.BigEndian.PutUint32(userID[12:], uint32(idx))
	userID[6] = userID[6]&0x0f | 0x70 // version 7
	userID[8] = userID[8]&0x3f | 0x80 // variant 10 of RFC 9562
	return userID
}

// formatUUID gives the canonical text form of a UUID in lower case. IAM reads
// ext.user_id in this form.
func formatUUID(uuid [16]byte) string {
	hexText := hex.EncodeToString(uuid[:])
	return hexText[0:8] + "-" + hexText[8:12] + "-" + hexText[12:16] + "-" + hexText[16:20] + "-" + hexText[20:]
}

// derivedBytes gives the first size bytes of SHA-256(label, idx).
func derivedBytes(label string, idx int, size int) []byte {
	hash := sha256.New()
	hash.Write([]byte(label))
	hash.Write(binary.BigEndian.AppendUint64(nil, uint64(idx)))
	return hash.Sum(nil)[:size]
}

// writeSeedSQL writes statements that replace all users and devices. The
// statements delete the old rows first, so a second seed gives the same data.
// Use the script only on the database of the load test.
func writeSeedSQL(output io.Writer, users []seedUser) error {
	writer := bufio.NewWriter(output)
	_, _ = fmt.Fprintln(writer, "DELETE FROM devices;")
	_, _ = fmt.Fprintln(writer, "DELETE FROM users;")

	for start := 0; start < len(users); start += seedBatchRows {
		batch := users[start:min(start+seedBatchRows, len(users))]
		_, _ = fmt.Fprint(writer, "INSERT INTO users (id, external_id, username, password_hash, password_key_version, phone_hash, state) VALUES ")
		for idx, user := range batch {
			if idx > 0 {
				_, _ = fmt.Fprint(writer, ",")
			}
			_, _ = fmt.Fprintf(writer, "(X'%x','%s','%s',X'%x',1,X'%x',1)",
				user.userID[:], user.externalID, user.username, user.passwordHash, user.phoneHash)
		}
		_, _ = fmt.Fprintln(writer, ";")
	}

	for start := 0; start < len(users); start += seedBatchRows {
		batch := users[start:min(start+seedBatchRows, len(users))]
		_, _ = fmt.Fprint(writer, "INSERT INTO devices (id, user_id, name, state, peer_pub, identity_pub) VALUES ")
		for idx, user := range batch {
			if idx > 0 {
				_, _ = fmt.Fprint(writer, ",")
			}
			_, _ = fmt.Fprintf(writer, "(%d,X'%x','loadtest',1,X'%x',X'%x')",
				user.deviceID, user.userID[:], user.peerPub, user.identityPub)
		}
		_, _ = fmt.Fprintln(writer, ";")
	}
	return writer.Flush()
}

// signTokens signs one access token for each user. RSA signatures are slow,
// so the work runs on all CPUs.
func signTokens(issuerKey *rsa.PrivateKey, users []seedUser, config seedConfig, now time.Time) ([]string, error) {
	tokens := make([]string, len(users))
	errs := make([]error, runtime.NumCPU())
	var (
		nextUser  int
		nextMutex sync.Mutex
		waitGroup sync.WaitGroup
	)

	for worker := range errs {
		waitGroup.Go(func() {
			for {
				nextMutex.Lock()
				idx := nextUser
				nextUser++
				nextMutex.Unlock()
				if idx >= len(users) {
					return
				}

				claims := tokenClaims{
					Issuer:    config.issuer,
					Subject:   users[idx].externalID,
					Audience:  config.audience,
					IssuedAt:  now.Unix(),
					ExpiresAt: now.Add(config.tokenTTL).Unix(),
					Scope:     "openid",
					Extension: tokenExtension{
						UserID:    formatUUID(users[idx].userID),
						PhoneHash: users[idx].phoneHash,
					},
				}
				token, err := signToken(issuerKey, issuerKeyID, claims)
				if err != nil {
					errs[worker] = err
					return
				}
				tokens[idx] = token
			}
		})
	}
	waitGroup.Wait()

	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return tokens, nil
}

// signToken makes a compact RS256 JWT.
func signToken(issuerKey *rsa.PrivateKey, keyID string, claims tokenClaims) (string, error) {
	header, err := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": keyID,
	})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, issuerKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// writeTargets writes one vegeta target for each user, one JSON object on
// each line. vegeta sends the targets in turn, so each user sends one
// request in each pass over the file.
func writeTargets(output io.Writer, users []seedUser, tokens []string, targetURL string) error {
	writer := bufio.NewWriter(output)
	encoder := json.NewEncoder(writer)
	for idx, user := range users {
		body, err := json.Marshal(ticketRequest{DeviceID: strconv.FormatUint(user.deviceID, 10)})
		if err != nil {
			return err
		}
		err = encoder.Encode(vegetaTarget{
			Method: "POST",
			URL:    targetURL,
			Header: map[string][]string{
				"Authorization": {"Bearer " + tokens[idx]},
				"Content-Type":  {"application/json"},
			},
			Body: body,
		})
		if err != nil {
			return err
		}
	}
	return writer.Flush()
}

// writeFileWith writes a file through write. It removes the file if write
// fails, so no partial file stays.
func writeFileWith(path string, write func(io.Writer) error) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, dataFileMode)
	if err != nil {
		return err
	}
	err = write(file)
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
