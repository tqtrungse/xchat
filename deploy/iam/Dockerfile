# The image of the IAM service.
#
# Build it from the root of the repository, because the go.mod of IAM replaces
# the pkg modules and services/internal/shared with local paths:
#   docker build -f deploy/iam/Dockerfile -t xchat-iam .
#
# GOWORK is off, as in CI: the build uses only the go.mod of IAM.
#
# IAM reads .prod.env from its working directory (/app). Environment variables
# override the values of that file. Mount the file, the TLS certificate, and
# the hub descriptor at run time. The image holds no config and no secret.

FROM golang:1.27.2 AS build

ENV GOWORK=off \
    CGO_ENABLED=0

WORKDIR /src
COPY pkg/ pkg/
COPY services/internal/shared/ services/internal/shared/
COPY services/iam/ services/iam/

WORKDIR /src/services/iam
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/iam ./cmd

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=build /out/iam /app/iam

USER nonroot:nonroot
EXPOSE 2008
ENTRYPOINT ["/app/iam"]
