/*
 * Copyright (c) 2026 tqtrungse@gmail.com. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

// Keycloak runs this script for each token that the mapper is on. The value of
// the last expression is the claim value. IAM requires a different UUIDv4 in
// ext.token_id for each access token, because POST /api/device/logout revokes one
// token by this ID. java.util.UUID.randomUUID gives a random UUIDv4.
java.util.UUID.randomUUID().toString();
