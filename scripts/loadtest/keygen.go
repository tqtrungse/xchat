/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	issuerKeyFile     = "issuer.key"
	hubDescriptorFile = "hub-descriptor.json"

	// The kinds of TLS certificate. The file of a kind is tls-<kind>.crt with
	// the key in tls-<kind>.key.
	certKindRSA   = "rsa"
	certKindECDSA = "ecdsa"

	// The test files hold only keys of the load test. The IAM container runs
	// as another user, so the files must be readable for all users.
	dataFileMode = 0o644
)

// hubDescriptor has the fields of the hub descriptor file of IAM. The values
// are the values of scripts/local/iam.sh. Nobody holds the private key, so no
// hub can accept a ticket. IAM only needs a valid file.
type hubDescriptor struct {
	Address   string `json:"address"`
	Audience  string `json:"audience"`
	KeyID     int    `json:"key_id"`
	PublicKey string `json:"public_key"`
	Protocol  string `json:"protocol"`
	Version   int    `json:"version"`
}

// runKeygen makes each missing file in the data directory. It keeps a file
// that exists, so the tokens of an earlier seed stay valid.
func runKeygen(args []string) error {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	dataDir := flags.String("data", ".data", "directory for the generated files")
	err := flags.Parse(args)
	if err != nil {
		return err
	}
	return keygen(*dataDir)
}

func keygen(dataDir string) error {
	err := os.MkdirAll(dataDir, 0o755)
	if err != nil {
		return err
	}

	err = writeIfAbsent(filepath.Join(dataDir, issuerKeyFile), newIssuerKeyPEM)
	if err != nil {
		return err
	}
	for _, kind := range []string{certKindRSA, certKindECDSA} {
		err = writeCertIfAbsent(dataDir, kind)
		if err != nil {
			return err
		}
	}
	return writeIfAbsent(filepath.Join(dataDir, hubDescriptorFile), newHubDescriptor)
}

// writeIfAbsent writes the output of generate to path if path does not exist.
func writeIfAbsent(path string, generate func() ([]byte, error)) error {
	_, err := os.Stat(path)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	content, err := generate()
	if err != nil {
		return fmt.Errorf("generate %s: %w", path, err)
	}
	return os.WriteFile(path, content, dataFileMode)
}

// writeCertIfAbsent writes the certificate and the key of kind. It makes
// both files again if one of them is missing, because they must match.
func writeCertIfAbsent(dataDir string, kind string) error {
	certPath := filepath.Join(dataDir, "tls-"+kind+".crt")
	keyPath := filepath.Join(dataDir, "tls-"+kind+".key")

	_, err := os.Stat(certPath)
	if err == nil {
		_, err = os.Stat(keyPath)
		if err == nil {
			return nil
		}
	}

	certPEM, keyPEM, err := newSelfSignedCert(kind)
	if err != nil {
		return fmt.Errorf("generate the %s certificate: %w", kind, err)
	}
	err = os.WriteFile(keyPath, keyPEM, dataFileMode)
	if err != nil {
		return err
	}
	return os.WriteFile(certPath, certPEM, dataFileMode)
}

// newIssuerKeyPEM makes the RSA key that signs the access tokens. IAM accepts
// only RS256.
func newIssuerKeyPEM() ([]byte, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return privateKeyPEM(privateKey)
}

// newSelfSignedCert makes a server certificate for the host names of IAM in
// the compose network and on the local machine.
func newSelfSignedCert(kind string) (certPEM []byte, keyPEM []byte, err error) {
	var signer crypto.Signer
	keyUsage := x509.KeyUsageDigitalSignature
	switch kind {
	case certKindRSA:
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
		// TLS 1.2 RSA key exchange needs this usage. TLS 1.3 does not use it.
		keyUsage |= x509.KeyUsageKeyEncipherment
	case certKindECDSA:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, nil, fmt.Errorf("unknown certificate kind %q", kind)
	}
	if err != nil {
		return nil, nil, err
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "iam"},
		DNSNames: []string{
			"iam",
			"localhost",
		},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.AddDate(1, 0, 0),
		KeyUsage:    keyUsage,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = privateKeyPEM(signer)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})
	return certPEM, keyPEM, nil
}

// newHubDescriptor makes a descriptor with a random X25519 public key.
func newHubDescriptor() ([]byte, error) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	descriptor := hubDescriptor{
		Address:   "localhost:2009",
		Audience:  "xchat-hub-local",
		KeyID:     1,
		PublicKey: base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()),
		Protocol:  "Noise_NK_25519_ChaChaPoly_SHA256",
		Version:   1,
	}
	return json.MarshalIndent(descriptor, "", "  ")
}

func privateKeyPEM(privateKey crypto.Signer) ([]byte, error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyDER,
	}), nil
}

// loadIssuerKey reads the RSA key that keygen wrote.
func loadIssuerKey(path string) (*rsa.PrivateKey, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(content)
	if block == nil {
		return nil, fmt.Errorf("%s has no PEM block", path)
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	rsaKey, isRSA := parsedKey.(*rsa.PrivateKey)
	if !isRSA {
		return nil, fmt.Errorf("%s does not hold an RSA key", path)
	}
	return rsaKey, nil
}
