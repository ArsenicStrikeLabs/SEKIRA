# syntax=docker/dockerfile:1
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

RUN addgroup -g 10001 -S sekira \
    && adduser -u 10001 -S -G sekira -h /tmp sekira \
    && mkdir -p /data /config \
    && chown -R 10001:10001 /data /config

USER 10001:10001
