/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"math/big"
	"net/http"
	"os/signal"
	"syscall"
	"time"
)

// jwk is one RSA public key in a JWKS (RFC 7517).
type jwk struct {
	KeyType   string `json:"kty"`
	KeyID     string `json:"kid"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

// runServeJWKS serves the public key of the issuer at /jwks.json until the
// process gets SIGINT or SIGTERM.
//
// IAM accepts an http JWKS URL only on a loopback address. Thus the issuer
// container shares the network namespace of the IAM container, and listens
// on 127.0.0.1.
func runServeJWKS(args []string) error {
	flags := flag.NewFlagSet("serve-jwks", flag.ContinueOnError)
	keyPath := flags.String("key", ".data/"+issuerKeyFile, "path of the issuer key")
	address := flags.String("addr", "127.0.0.1:8899", "listen address")
	err := flags.Parse(args)
	if err != nil {
		return err
	}

	issuerKey, err := loadIssuerKey(*keyPath)
	if err != nil {
		return err
	}
	handler, err := newJWKSHandler(&issuerKey.PublicKey)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	server := &http.Server{
		Addr:              *address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	err = server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// newJWKSHandler gives a handler that answers GET /jwks.json with the key.
// The key does not change, so the handler encodes the body one time.
func newJWKSHandler(publicKey *rsa.PublicKey) (http.Handler, error) {
	body, err := json.Marshal(jwkSet{Keys: []jwk{publicJWK(publicKey)}})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /jwks.json", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write(body)
	})
	return mux, nil
}

func publicJWK(publicKey *rsa.PublicKey) jwk {
	return jwk{
		KeyType:   "RSA",
		KeyID:     issuerKeyID,
		Use:       "sig",
		Algorithm: "RS256",
		Modulus:   base64.RawURLEncoding.EncodeToString(publicKey.N.Bytes()),
		Exponent:  base64.RawURLEncoding.EncodeToString(big.NewInt(int64(publicKey.E)).Bytes()),
	}
}
