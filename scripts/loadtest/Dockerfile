# The tools image of the load test: vegeta and the loadtest command.
#
# The image keeps the Go base image, because run.sh needs a shell in the
# container: vegeta attack sends its results through a pipe to vegeta report,
# so the large raw results never leave the container.

FROM golang:1.27.2

ENV GOWORK=off \
    CGO_ENABLED=0

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/tsenart/vegeta/v12@v12.13.0

WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -o /usr/local/bin/loadtest .

WORKDIR /data
