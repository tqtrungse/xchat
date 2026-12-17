# IAM deployment

`Dockerfile` builds the IAM image from the repository root with `GOWORK=off`:

```bash
docker build -f deploy/iam/Dockerfile -t xchat-iam .
```

## TLS at the load balancer

IAM serves HTTPS when `HTTP_SERVER_CERT_FILE` and `HTTP_SERVER_KEY_FILE` are both
set. It serves HTTP when both are empty. Then a load balancer must end the TLS of
the clients. Use this mode in production:

- The load balancer does the TLS handshake of each device. A new TLS
  connection costs IAM much CPU, and devices connect again in large numbers,
  for example after a restart of the hub.
- The load balancer keeps a small number of connections to IAM open, and sends
  the requests of many devices on them.

The load test in `scripts/loadtest` shows the difference on one IAM instance
with 4 CPUs:

| Path to IAM | Rate with 100% success |
|---|---|
| New TLS connection for each request, RSA-2048 certificate | about 2 000 req/s |
| New TLS connection for each request, ECDSA P-256 certificate | about 10 000 req/s |
| Kept HTTP connections, TLS at the load balancer | about 20 000 req/s |

### Settings of IAM

| Setting | Value | Reason |
|---|---|---|
| `HTTP_SERVER_CERT_FILE`, `HTTP_SERVER_KEY_FILE` | empty | IAM serves HTTP. |
| `HTTP_SERVER_TRUSTED_PROXIES` | the IP addresses or the CIDR ranges of the load balancer | The access log then has the IP of the client, not of the load balancer. |
| `HTTP_IDLE_TIMEOUT` | longer than the idle timeout of the load balancer (default 75s) | Otherwise the load balancer can send a request on a connection that IAM closes, and the client gets 502. |
| `HTTP_MAX_IN_FLIGHT_REQUESTS`, `HTTP_IN_FLIGHT_WAIT` | 256 and 10ms for 4 CPUs (the default) | Above the capacity of the instance, IAM answers 503 `busy` at a low cost and keeps the accepted requests fast. Without the limit, an overload makes the requests pass their deadline, and the throughput falls. |

### Rules for the deployment

- A client MUST NOT reach the port of IAM directly. Each request carries a
  bearer token, and IAM gets it without encryption. Let only the load balancer
  connect: use a security group, or a NetworkPolicy in Kubernetes.
- Put only the addresses of the load balancer in `HTTP_SERVER_TRUSTED_PROXIES`.
  A client that connects from an address in the list can send a false client IP.
- The load balancer MUST keep its connections to IAM open. A new connection for
  each request moves the cost back to IAM.
- The health check is `GET /readyz` with the success code 204. Do not make
  `/healthz` and `/readyz` public.
- Do not let the load balancer send a request again to another instance after
  503 `busy`, for example with `http_503` in `proxy_next_upstream` of NGINX.
  In an overload, each instance is full, and the new tries add load. The client
  tries again after `Retry-After`.
- IAM waits up to 30s for the active requests after SIGTERM. Give the load
  balancer time to stop sending requests to a pod that stops. In Kubernetes 1.30
  or later, use `lifecycle.preStop.sleep.seconds`, because the image has no
  shell.

## AWS Application Load Balancer

`alb-ingress.yaml` is an example for the AWS Load Balancer Controller on EKS. It
makes an ALB with an HTTPS listener and an HTTP target group.

- Use an ACM certificate with ECDSA P-256:
  `aws acm request-certificate --domain-name iam.example.com --validation-method DNS --key-algorithm EC_prime256v1`.
- Set the security policy. The default of the controller,
  `ELBSecurityPolicy-2016-08`, has no TLS 1.3.
- Use the ALB, not a Network Load Balancer. An NLB does not send the requests
  of many clients on one connection: each client connection gets its own
  connection to IAM, also with a TLS listener.
- `HTTP_SERVER_TRUSTED_PROXIES` holds the CIDR ranges of the subnets of the ALB.
- For a known peak, reserve ALB capacity in advance (LCU reservation). The ALB
  scales by itself, but a sudden peak of new TLS connections can be faster.

## NGINX

`nginx.conf` is an example for NGINX 1.25.1 or later. It ends TLS, keeps
upstream connections open with `keepalive`, and sends the client IP in
`X-Forwarded-For`. Put the address of NGINX in `HTTP_SERVER_TRUSTED_PROXIES`.

Open source NGINX has only passive health checks (`max_fails`,
`fail_timeout`). It does not call `/readyz`.

## TLS also between the load balancer and IAM

To encrypt also the network between the load balancer and IAM, set both TLS
files of IAM. The load balancer must still keep its connections open.

- ALB: set `alb.ingress.kubernetes.io/backend-protocol: HTTPS` and
  `alb.ingress.kubernetes.io/healthcheck-protocol: HTTPS`. The ALB does not
  validate the certificate of a target, so a self-signed ECDSA P-256
  certificate is sufficient.
- NGINX: use `proxy_pass https://iam;`.
