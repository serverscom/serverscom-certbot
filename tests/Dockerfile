FROM debian:trixie-slim

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        apache2 certbot nginx openssl python3-certbot-apache python3-certbot-nginx python3-cryptography \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /test
ENV SERVERSCOM_TEST_CONTAINER=1
