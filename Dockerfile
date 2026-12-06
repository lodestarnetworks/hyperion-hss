# syntax=docker/dockerfile:1.7
# Hyperion HSS — static, CGO-free build on a distroless non-root base.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=1.2.2
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/hyperion-hss ./cmd/hyperion-hss && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/hyperion-probe ./cmd/hyperion-probe

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="Hyperion HSS" \
      org.opencontainers.image.description="Multi-tenant 3GPP Home Subscriber Server for the Community Networks Federation" \
      org.opencontainers.image.vendor="Lodestar Networks"
COPY --from=build /out/hyperion-hss /out/hyperion-probe /usr/local/bin/
COPY LICENSE THIRD_PARTY_NOTICES.txt /usr/share/doc/hyperion-hss/
USER nonroot:nonroot
ENV HSS_DB_DSN=/var/lib/hss/hss.db \
    HSS_HTTP_LISTEN=:8080
VOLUME ["/var/lib/hss"]
# Diameter (TCP and SCTP), Diameter over TLS, HTTP API/console, metrics.
EXPOSE 3868/tcp 3868/sctp 5658/tcp 8080/tcp 9090/tcp
ENTRYPOINT ["/usr/local/bin/hyperion-hss"]
