FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod *.go ./
COPY internal/ internal/
ARG VERSION=dev
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$VERSION" -o /serverscom-certbot .

FROM alpine:3.23
LABEL org.opencontainers.image.source="https://github.com/serverscom/serverscom-certbot" \
      org.opencontainers.image.description="Synchronize Servers.com managed Let's Encrypt certificates"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /serverscom-certbot /usr/local/bin/serverscom-certbot
ENTRYPOINT ["/usr/local/bin/serverscom-certbot"]
CMD ["--help"]
