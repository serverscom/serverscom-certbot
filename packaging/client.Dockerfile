# GoReleaser supplies the tested binary for each target platform.
FROM alpine:3.23
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/serverscom-certbot /usr/local/bin/serverscom-certbot
ENTRYPOINT ["/usr/local/bin/serverscom-certbot"]
CMD ["--help"]
