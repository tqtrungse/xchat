/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package http

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"xchat/pkg/config"
)

const (
	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 10 * time.Second
	defaultWriteTimeout      = 30 * time.Second
	// A load balancer keeps idle connections to IAM. The AWS ALB and an NGINX
	// upstream close them after 60s by default. IAM must keep them open longer,
	// so that the load balancer closes each one first. See IdleTimeout.
	defaultIdleTimeout    = 75 * time.Second
	defaultMaxHeaderBytes = 16384
)

type Config struct {
	// Addr is the TCP address that the server listens on, in the format
	// "host:port". If the host is empty, the server listens on all interfaces.
	//
	// Required.
	Addr string

	// OIDCIssuer is the issuer URL of the OIDC provider. The server accepts a
	// JWT only if its "iss" claim is equal to this value.
	//
	// Required.
	OIDCIssuer string

	// OIDCAudience is the audience of this service. The server accepts a JWT
	// only if its "aud" claim contains this value.
	//
	// Required.
	OIDCAudience string

	// OIDCJWKSURL is the URL of the JWKS document of the OIDC provider. The
	// server gets the public keys from this URL to verify each JWT signature.
	//
	// Required.
	OIDCJWKSURL string

	// BearerRealm is the realm in the WWW-Authenticate header of each
	// authentication error. If it is empty, the header has no realm attribute.
	//
	// Optional.
	BearerRealm string

	// CertFile is the path to the PEM file of the TLS certificate. If a CA
	// signs the certificate, the file must contain the server certificate,
	// then the intermediate certificates, then the CA certificate.
	//
	// Set CertFile and KeyFile to serve HTTPS. Leave both empty to serve HTTP
	// without TLS. Then a load balancer or a reverse proxy must end the TLS of
	// the clients, and a client must not reach the port of the server
	// directly. The bearer token of each request passes the network between
	// the load balancer and the server without encryption.
	//
	// Optional. Set both files or neither.
	CertFile string

	// KeyFile is the path to the PEM file of the private key for CertFile.
	//
	// Optional. Set both files or neither.
	KeyFile string

	// TrustedProxies is the list of the IP addresses and the CIDR ranges of
	// the proxies that send the client IP in X-Forwarded-For or X-Real-IP. The
	// server takes the client IP from these headers only when the TCP peer is
	// in this list. Otherwise it takes the IP of the TCP peer.
	//
	// Put only the addresses of the load balancer in the list. A client that
	// connects from an address in the list can send a false client IP.
	//
	// Optional. Empty means that the server trusts no proxy.
	TrustedProxies []string

	// ReadHeaderTimeout is the maximum time to read the request line and the
	// request headers. It stops a client that sends the headers very slowly
	// and holds a connection open.
	//
	// Default: 5s
	ReadHeaderTimeout time.Duration

	// ReadTimeout is the maximum time to read a full request, which includes
	// the body.
	//
	// Default: 10s
	ReadTimeout time.Duration

	// WriteTimeout is the maximum time to write a response. The server starts
	// this time again when it reads the headers of each new request.
	//
	// Default: 30s
	WriteTimeout time.Duration

	// IdleTimeout is the maximum time that a keep-alive connection waits for
	// the next request. After this time, the server closes the connection.
	//
	// Behind a load balancer, the value must be longer than the idle timeout
	// of the load balancer. Otherwise the load balancer can send a request on
	// a connection that the server closes at the same time, and the client
	// gets 502.
	//
	// Default: 75s
	IdleTimeout time.Duration

	// MaxHeaderBytes is the maximum size in bytes of the request line and the
	// request headers. It does not limit the size of the request body. If the
	// value is zero or negative, the default applies.
	//
	// Default: 16384
	MaxHeaderBytes int
}

// LoadConfig reads HTTP, TLS certificate, proxy, and OIDC settings and applies
// server defaults. A negative timeout disables that timeout.
// A nil loader is an empty source. LoadConfig returns an error if a required field is
// empty, if only one TLS file is set, if a proxy is not an IP address or a CIDR
// range, or if a value has a wrong type.
func LoadConfig(loader config.Loader) (Config, error) {
	var (
		c   Config
		err error
	)
	if loader != nil {
		c.Addr, err = loader.GetStringTrimmed("HTTP_SERVER_ADDR")
		if err != nil {
			return Config{}, err
		}

		c.CertFile, err = loader.GetStringTrimmed("HTTP_SERVER_CERT_FILE")
		if err != nil {
			return Config{}, err
		}

		c.KeyFile, err = loader.GetStringTrimmed("HTTP_SERVER_KEY_FILE")
		if err != nil {
			return Config{}, err
		}

		c.TrustedProxies, err = loader.ListStrings("HTTP_SERVER_TRUSTED_PROXIES", ",")
		if err != nil {
			return Config{}, err
		}

		c.ReadHeaderTimeout, err = loader.GetDuration("HTTP_READ_HEADER_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.ReadTimeout, err = loader.GetDuration("HTTP_READ_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.WriteTimeout, err = loader.GetDuration("HTTP_WRITE_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.IdleTimeout, err = loader.GetDuration("HTTP_IDLE_TIMEOUT")
		if err != nil {
			return Config{}, err
		}

		c.MaxHeaderBytes, err = loader.GetInt("HTTP_MAX_HEADER_BYTES")
		if err != nil {
			return Config{}, err
		}

		c.OIDCIssuer, err = loader.GetStringTrimmed("HTTP_SERVER_OIDC_ISSUER")
		if err != nil {
			return Config{}, err
		}

		c.OIDCAudience, err = loader.GetStringTrimmed("HTTP_SERVER_OIDC_AUDIENCE")
		if err != nil {
			return Config{}, err
		}

		c.OIDCJWKSURL, err = loader.GetStringTrimmed("HTTP_SERVER_OIDC_JWKS_URL")
		if err != nil {
			return Config{}, err
		}

		c.BearerRealm, err = loader.GetStringTrimmed("HTTP_SERVER_BEARER_REALM")
		if err != nil {
			return Config{}, err
		}
	}
	c.applyDefault()

	err = c.validate()
	if err != nil {
		return Config{}, err
	}
	return c, nil
}

// applyDefault puts the default value in each timeout that is zero. It also
// puts the default value in MaxHeaderBytes if it is zero or negative. A
// negative timeout stays negative, because it disables that timeout.
func (c *Config) applyDefault() {
	if c.ReadHeaderTimeout == 0 {
		c.ReadHeaderTimeout = defaultReadHeaderTimeout
	}
	if c.ReadTimeout == 0 {
		c.ReadTimeout = defaultReadTimeout
	}
	if c.WriteTimeout == 0 {
		c.WriteTimeout = defaultWriteTimeout
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = defaultIdleTimeout
	}
	if c.MaxHeaderBytes <= 0 {
		c.MaxHeaderBytes = defaultMaxHeaderBytes
	}
}

// TLSEnabled reports whether the server serves HTTPS. It serves HTTP when the
// config has no certificate.
func (c *Config) TLSEnabled() bool {
	return len(c.CertFile) > 0
}

// validate returns an error if a required field is empty, if only one TLS file
// is set, or if a trusted proxy is not an IP address or a CIDR range.
func (c *Config) validate() error {
	if len(c.Addr) == 0 {
		return errors.New("HTTP_SERVER_ADDR is required")
	}
	// One file without the other is a configuration mistake. Do not change it
	// to HTTP without TLS.
	if (len(c.CertFile) == 0) != (len(c.KeyFile) == 0) {
		return errors.New("set both HTTP_SERVER_CERT_FILE and HTTP_SERVER_KEY_FILE for HTTPS, or neither for HTTP")
	}
	for _, proxy := range c.TrustedProxies {
		if !isIPOrPrefix(proxy) {
			return fmt.Errorf("HTTP_SERVER_TRUSTED_PROXIES: %q is not an IP address or a CIDR range", proxy)
		}
	}
	if len(c.OIDCIssuer) == 0 {
		return errors.New("HTTP_SERVER_OIDC_ISSUER is required")
	}
	if len(c.OIDCAudience) == 0 {
		return errors.New("HTTP_SERVER_OIDC_AUDIENCE is required")
	}
	if len(c.OIDCJWKSURL) == 0 {
		return errors.New("HTTP_SERVER_OIDC_JWKS_URL is required")
	}
	return nil
}

// isIPOrPrefix reports whether value is an IP address or a CIDR range, the two
// forms that gin.Engine.SetTrustedProxies accepts. The check runs before the
// database opens, so a wrong value stops the start early.
func isIPOrPrefix(value string) bool {
	addr, err := netip.ParseAddr(value)
	if err == nil {
		// gin does not accept an IPv6 zone such as fe80::1%eth0.
		return len(addr.Zone()) == 0
	}
	_, err = netip.ParsePrefix(value)
	return err == nil
}
