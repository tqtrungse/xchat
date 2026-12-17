# xchat

## Repository layout

The repository has one Go module for each deployable and for the shared code.
`go.work` joins them for the editor and for local runs.

```
go.work
pkg/                 one Go module for each folder:
  bytesconv/         module xchat/pkg/bytesconv
  collection/        module xchat/pkg/collection
  config/            module xchat/pkg/config
  cpu/               module xchat/pkg/cpu
  database/          module xchat/pkg/database: SQL client and GORM helpers
  generator/         module xchat/pkg/generator
  httpx/             module xchat/pkg/httpx: gin helpers for responses and claims
  jitter/            module xchat/pkg/jitter
  jwt/               module xchat/pkg/jwt
  k8s/               module xchat/pkg/k8s
  log/               module xchat/pkg/log: logger, zap fork, and test helpers
  pool/              module xchat/pkg/pool: generic pools
  reject/            module xchat/pkg/reject
  secret/            module xchat/pkg/secret: AWS Secrets Manager client
  uuidx/             module xchat/pkg/uuidx: parse a UUID by version, binary(16) values
services/
  iam/               module xchat/services/iam
    cmd/             main package, bootstrap, and the .template.env file
    internal/        code that only this service can import
    openspec/        specs and change proposals of IAM (OpenSpec)
  internal/shared/   module xchat/services/internal/shared: types that several
                     services share
deploy/              docker compose, Keycloak realm, images, load balancer examples
scripts/             helper scripts that the tasks call
Taskfile.yaml        common commands: run `task` to list them
```

- A service reaches a `pkg` module and `internal/shared` through `replace`
  directives in its `go.mod`. Therefore, the module also builds without
  `go.work`. Run `task iam:check:isolated` and `task pkg:check:isolated` to
  check that.
- Every service can import `services/internal/shared`. `pkg` cannot, because
  the Go rule for an `internal` directory limits it to the code under
  `services/`. Another service cannot import `services/iam/internal` either.
  The compiler rejects both.
- `services/internal/shared` must not import a service. Its dependency would
  then point back to the service, and the modules would form a cycle. The rest
  of a model, such as `user.Info`, stays in the domain package of its service.
- A service reads its config relative to its own directory. Run it from
  `services/<name>`, or use `task iam:run`.

## IAM

IAM is the identity service of xchat. Auth0 verifies the phone number of the
user with a one-time SMS code and gives an access token. IAM accepts that token,
registers each device of the user, and issues the short-lived tickets that a
device uses to connect to the hub.

The behavior of IAM is in `services/iam/openspec/specs`:

| Spec                     | Content                                                     |
| ------------------------ | ----------------------------------------------------------- |
| `request-authentication` | Bearer token, the `ext` claim, and the phone hash contract  |
| `http-api`               | Shared rules: transport, body limits, error format, `busy`  |
| `device-registration`    | `POST /api/device/register`                                 |
| `password-credential`    | Client derivation of the credential, test vectors, storage |
| `device-ticket`          | `POST /api/device/ticket` and the ticket format             |
| `logout`                 | `POST /api/logout` and the Auth0 logout handoff             |
| `service-runtime`        | Configuration, health probes, limits, and shutdown          |

Run `openspec list --specs` or `openspec show <spec>` from `services/iam`. A
change of behavior starts as a proposal in `services/iam/openspec/changes`.

Each configuration key is in `services/iam/cmd/.template.env` with its default.
For local development with Keycloak, see `deploy/auth/local/README.md`. To run
IAM behind a load balancer that ends TLS (AWS ALB or NGINX), see
`deploy/iam/README.md`.
