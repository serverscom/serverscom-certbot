FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
WORKDIR /src/webhook
COPY webhook/go.mod webhook/go.sum ./
RUN go mod download
COPY internal/api/ /src/internal/api/
COPY internal/pki/ /src/internal/pki/
COPY webhook/*.go ./
COPY webhook/issuer/ ./issuer/
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /webhook .

FROM scratch
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/serverscom/serverscom-certbot" \
      org.opencontainers.image.description="Servers.com DNS-01 webhook and managed certificate issuer for cert-manager" \
      org.opencontainers.image.version=$VERSION
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /webhook /webhook
USER 65532:65532
ENTRYPOINT ["/webhook"]
