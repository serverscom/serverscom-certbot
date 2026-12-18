FROM alpine:3.23 AS roots
FROM scratch
ARG TARGETPLATFORM
COPY --from=roots /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY $TARGETPLATFORM/webhook /webhook
USER 65532:65532
ENTRYPOINT ["/webhook"]
