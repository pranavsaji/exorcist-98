# syntax=docker/dockerfile:1.7
FROM golang:1.23.2-bookworm@sha256:b37a4f68ada94fc7d424db992566e1aa07f46c82a2ce706d8d0f9e36bf19cb8d AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api

FROM debian:bookworm-slim@sha256:15948c8f8ea3a82b197353e663c44be8d2fc68081dc7743c04b136546a5110f6 AS tools
ARG GRPC_HEALTH_PROBE_VERSION=v0.4.34
ARG GRPC_HEALTH_PROBE_SHA256=208651456d8f7c9f4cb64602c1829ed3eb61b5aa1dff9d606625edd308392815
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && curl -fsSL -o /grpc_health_probe \
      https://github.com/grpc-ecosystem/grpc-health-probe/releases/download/${GRPC_HEALTH_PROBE_VERSION}/grpc_health_probe-linux-amd64 \
 && echo "${GRPC_HEALTH_PROBE_SHA256}  /grpc_health_probe" | sha256sum -c - \
 && chmod +x /grpc_health_probe

FROM gcr.io/distroless/static-debian12:nonroot@sha256:c593b71008bc58f5772c23993ccaf4fbe2723e53e8e15d3aca385c2af261fbcb
COPY --from=build /out/api /api
COPY --from=tools /grpc_health_probe /grpc_health_probe
USER nonroot:nonroot
ENTRYPOINT ["/api"]
