# Local Keycloak for IAM

This setup is for local development only. Keycloak imports the realm `iam-local`
from `auth-realm.json`. The realm has a password-grant test client `iam-test`
and a test user `iam-test` / `iam-test-password`. The client adds `iam-api` to
the audience of the access token, and puts the `ext` claim of IAM in it.

## Start Keycloak

`scripts/local/infra.sh` starts the services of
`deploy/local-docker-compose.yaml`. It reads two environment files:

- `deploy/auth/local/.env` with the Keycloak settings:

  ```sh
  AUTH_REALM_JSON=/absolute/path/to/xchat/deploy/auth/local/auth-realm.json
  AUTH_ADMIN_USER=admin
  AUTH_ADMIN_PASSWORD=<choose a password>
  ```

  Docker Compose resolves a relative `AUTH_REALM_JSON` from the `deploy`
  folder, so an absolute path is the simplest choice.

- `deploy/mysql/local/.env`, created from `deploy/mysql/local/.template`.

Start Keycloak from the repository root:

```sh
scripts/local/infra.sh up -d keycloak
```

Keycloak listens on `http://localhost:8180`. The host port is not 8080,
because local tools often take that port. Check that the JWKS has a key:

```sh
curl -s http://localhost:8180/realms/iam-local/protocol/openid-connect/certs
```

The response must be JSON with a non-empty `keys` array.

Keycloak requires the import file name `<realm>-realm.json`, so the compose
file mounts `auth-realm.json` as `iam-local-realm.json`. If you rename the realm,
change that mount too, or Keycloak fails with `File name / realm name
mismatch`.

Keycloak imports a realm only when the realm does not exist. After a change to
`auth-realm.json` or to `token-id-mapper/`, recreate the container:

```sh
scripts/local/infra.sh up -d --force-recreate keycloak
```

### Token ID mapper

IAM requires a different UUIDv4 in `ext.token_id` for each access token, because
`POST /api/device/logout` revokes one token by this ID. Keycloak has no built-in mapper
that makes a random value, so the realm uses the script mapper in
`token-id-mapper/`. Keycloak loads a script mapper only from a JAR in its
providers folder, and only with the feature `scripts`:

- `scripts/local/infra.sh` builds `providers/token-id-mapper.jar` from
  `token-id-mapper/` at each run. It needs `zip`, or `jar` of a JDK. Git ignores
  the `providers/` folder.
- The compose file mounts the JAR and starts Keycloak with `--features=scripts`.
  If the JAR is missing, `docker compose` stops with an error. Start the
  services with `scripts/local/infra.sh`, not with `docker compose` directly.

Without the mapper, the token has no `ext.token_id`, and IAM answers 401
`invalid_token` to each request under `/api`.

## Start IAM

`../../../services/iam/cmd/.template.env` has the OIDC settings for this realm:

```sh
HTTP_SERVER_OIDC_ISSUER=http://localhost:8180/realms/iam-local
HTTP_SERVER_OIDC_AUDIENCE=iam-api
HTTP_SERVER_OIDC_JWKS_URL=http://localhost:8180/realms/iam-local/protocol/openid-connect/certs
HTTP_SERVER_OIDC_LOGOUT_URL=http://localhost:8180/realms/iam-local/protocol/openid-connect/logout?client_id=iam-test&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8180%2Frealms%2Fiam-local%2Faccount%2F
```

IAM accepts these `http` URLs only because the host is a loopback address. Any
other host must use `https`.

`POST /api/device/logout` returns `HTTP_SERVER_OIDC_LOGOUT_URL` to the client. IAM does
not start if this URL is not under the issuer. Keycloak follows OIDC
RP-Initiated Logout, so the URL takes the redirect URL in
`post_logout_redirect_uri`, not in `returnTo` as the Auth0 endpoint `/v2/logout`
does. Keycloak accepts only a redirect URL that the client `iam-test` lists in
`post.logout.redirect.uris`. The realm lists the account page of the realm. If
you change the redirect URL, change that attribute too.

Create the local config once, then start IAM:

```sh
cp services/iam/cmd/.template.env services/iam/cmd/.local.env
scripts/local/iam.sh
```

The script creates a self-signed certificate for `localhost`. It also generates
an Ed25519 ticket signing key in the local AWS Secrets Manager (moto), and a
**fake** hub descriptor, if they do not exist. The script needs the AWS CLI. No hub holds the private key of the fake descriptor, so a client cannot
use a ticket from this setup to connect to a hub. The script runs IAM with
`-env=local`. IAM reports readiness after it loads the JWKS:

```sh
curl -k -i https://localhost:2008/readyz
```

`204` means that IAM can verify a token. `503` means that IAM has no key yet;
the log of IAM shows the reason.

## Get an access token

Get the token from the same host and port as the issuer above. Keycloak puts
that URL in the `iss` claim, and IAM rejects a token from another issuer.
This command requires `jq`:

```sh
ACCESS_TOKEN="$(curl -fsS -X POST \
  http://localhost:8180/realms/iam-local/protocol/openid-connect/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=password' \
  --data-urlencode 'client_id=iam-test' \
  --data-urlencode 'username=iam-test' \
  --data-urlencode 'password=iam-test-password' | jq -r .access_token)"
```

The realm puts the `ext` claim in the token with `ext.token_id`, `ext.user_id`,
and `ext.phone_hash`. Each token gets a new `ext.token_id`, so a logout revokes
only the token that it sends. Keycloak cannot compute an HMAC, so the test user has the
fixed value `AQIDBAUGBwgJCgsMDQ4PEA==` (the bytes 0x01 to 0x10) in the attribute
`phone_hash`. This value is not the hash of a real number. The contract of the
claim is in `services/iam/openspec/specs/request-authentication/spec.md`.

Send the token to an authenticated route under `/api`:

```sh
curl -k -H "Authorization: Bearer $ACCESS_TOKEN" https://localhost:2008/api/...
```
