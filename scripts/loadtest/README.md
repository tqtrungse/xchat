# IAM load test

This load test finds the limit of one IAM pod with 4 CPUs on
`POST /api/device/ticket`, and the part that sets the limit: TLS, the MySQL
pool, or the CPU of IAM.

The stack runs on one machine in containers. Use the results to compare
scenarios and to find the order of the bottlenecks. Do not use the absolute
requests per second as the capacity of production: the machine is not the
production hardware, MySQL shares the machine, and the network has no real
latency.

## Requirements

- A Docker engine with at least 11 CPUs and 8 GB of memory (OrbStack or Docker
  Desktop).
- Go, `task`, and `jq` on the host.

## Run

```bash
task loadtest:up            # build the images, start the stack, migrate the schema
task loadtest:seed          # 150 000 users and devices, and one vegeta target for each user
task loadtest:smoke         # check the setup
task loadtest:run SCENARIO=A
task loadtest:run SCENARIO=D
task loadtest:run SCENARIO=B
task loadtest:run SCENARIO=C
task loadtest:down          # or loadtest:clean to remove the database and .data
```

Each run writes `.data/results/<time>-<scenario>/summary.md`, the vegeta
report of each step, and the CPU samples of each container. The columns
`2xx p50` and `2xx p99` come from a second report with only the 2xx responses
(`step-<rate>-2xx.json`). Above the capacity of IAM, the fast 503 responses of
the in-flight limit make the latency of all responses look lower.

## Scenarios

| Scenario | Connection | IAM certificate | MySQL connections |
|---|---|---|---|
| A | keep-alive | RSA-2048 | 8 |
| D | keep-alive | RSA-2048 | 32 |
| B | new TLS connection for each request | RSA-2048 | 32 |
| C | new TLS connection for each request | ECDSA P-256 | 32 |
| E | keep-alive | ECDSA P-256 | 32 |
| F | keep-alive | none (HTTP) | 32 |
| G | new TCP connection for each request | none (HTTP) | 32 |

- A and D show if the pool size limits IAM.
- B and C show the cost of the TLS handshake when all devices connect again,
  for example after a restart of the hub.
- E is D with the certificate of C. It shows the cost of the connections that
  vegeta opens again when the latency increases.
- F and G show IAM behind a load balancer that ends TLS. IAM gets no
  certificate files and serves HTTP.
- G is not valid above about 5 000 req/s on one machine. All connections go
  from one client address to one IAM address, and each closed connection stays
  in TIME_WAIT. After some seconds vegeta cannot open connections at the rate
  of the step, while IAM is almost idle. The summary marks these steps as not
  valid. A load balancer usually keeps its connections to IAM open, so F is the
  usual case.

`LOADTEST_POOL` replaces the number of MySQL connections of a scenario.
`LOADTEST_INTERPOLATE` sets `SQL_DATABASE_INTERPOLATE_PARAMS` of IAM (default
`true`, as in `services/iam/cmd/.template.env`).

Each scenario starts a new IAM process, sends 10 s of warm-up, and then sends
the steps 1k, 2k, 5k, 10k, 20k, 30k, and 40k req/s for 45 s each. It stops
after the first step with less than 95% success. Set `LOADTEST_RATES` and
`LOADTEST_DURATION` to change the steps. Above the capacity of IAM, the
in-flight limit gives 503 to the extra requests, so the success falls below 95%
while IAM still serves its capacity. To measure an overload, run each rate
alone, for example `LOADTEST_RATES=30000`.

## Parts of the stack

| Service | CPUs | Role |
|---|---|---|
| `iam` | 4 | The image of `deploy/iam/Dockerfile`, with `iam.env` |
| `issuer` | 0.5 | Serves the JWKS of the test issuer. IAM accepts an http JWKS URL only on a loopback address, so this container shares the network namespace of IAM |
| `mysql` | 3 | MySQL 8.0 with its own volume |
| `secrets` | 0.5 | moto as AWS Secrets Manager |
| `tools` | 4 | vegeta and the `loadtest` command |

The `loadtest` command (Go, standard library only) makes the test data:

- `keygen`: the issuer key, an RSA and an ECDSA certificate, and a fake hub
  descriptor. It keeps the files that exist.
- `seed`: `seed.sql` and `targets.json`. Each user has one device and one
  RS256 access token with the claims of IAM (`ext.user_id`, `ext.phone_hash`).
- `secrets`, `serve-jwks`, `smoke`, `summarize`: see `run.sh`.

## Read the results

- vegeta sends the targets in turn. At 30 000 req/s, each of the 150 000 users
  sends one request each 5 s. This is the refill rate of the limiter, so a
  429 shows a problem of the test, not a limit of IAM.
- A step is valid only if vegeta reaches 98% of the target rate and uses less
  than 80% of its CPUs. Otherwise vegeta, not IAM, limits the result.
- The client of B and C has one IP address. At a high rate of new
  connections, the client can run out of ports. An error such as
  `cannot assign requested address` is a limit of the test.
