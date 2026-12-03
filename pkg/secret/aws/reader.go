/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package aws

import (
	"context"
	"errors"
	"fmt"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// Reader reads secrets from AWS Secrets Manager.
type Reader struct {
	client *secretsmanager.Client
}

// New creates a Reader with the default AWS Config. The AWS SDK reads the
// region, the credentials, and the endpoint (AWS_ENDPOINT_URL_SECRETS_MANAGER)
// from the process environment and the shared AWS files. optionFns change the
// options of the client after the default config, for example in a test. New
// does not send a request.
func New(ctx context.Context, optionFns ...func(*secretsmanager.Options)) (*Reader, error) {
	awsConfig, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load the AWS config: %w", err)
	}
	return &Reader{client: secretsmanager.NewFromConfig(awsConfig, optionFns...)}, nil
}

// Read gives the string value of the current version of the secret. secretID is
// the name or the ARN of the secret. Read rejects a secret that has only a
// binary value. An error contains the secret ID, and not the value.
func (r *Reader) Read(ctx context.Context, secretID string) (string, error) {
	if r == nil || r.client == nil {
		return "", errors.New("secrets manager client is nil")
	}

	output, err := r.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
		SecretId: sdkaws.String(secretID),
	})
	if err != nil {
		return "", fmt.Errorf("failed to get secret %q: %w", secretID, err)
	}
	if output.SecretString == nil {
		return "", fmt.Errorf("secret %q has no string value", secretID)
	}
	return *output.SecretString, nil
}
