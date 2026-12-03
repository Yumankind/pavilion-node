# The live agent's image, `pavilion-live:1` (docs/LIVE.md §11b #6): the `pavilion-live-agent` program
# (node/live-agent/), run by the node in a live session's sandbox as `sh -c 'exec pavilion-live-agent'`
# (node/src/live_agent.rs `spec_for`). It holds no key and needs nothing at run time but its broker: no DNS, no
# certificates, no model files (a local pipeline's models are the host's, reached through the broker's fast lane).
#
# Build it with `node/images/live/build.sh` (Apple `container` on a Mac, Docker or Podman elsewhere); never pushed.
# The context is node/live-agent/ alone.

# 1. The program, static with musl. str0m's DTLS certificate comes from aws-lc (through its `dimpl`), which needs a C
#    compiler, cmake and perl to build; they stay in this stage.
FROM docker.io/library/rust:1-alpine3.22 AS build
RUN apk add --no-cache musl-dev build-base cmake perl clang
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked \
 && install -m 0755 target/release/pavilion-live-agent /pavilion-live-agent

# 2. What runs: Alpine for its `sh` (the sandbox starts every job with `sh -c`), the program, and a user that isn't root.
FROM docker.io/library/alpine:3.22
RUN adduser -D -H -u 10001 -s /sbin/nologin live
COPY --from=build /pavilion-live-agent /usr/local/bin/pavilion-live-agent
USER 10001:10001
WORKDIR /tmp
# Not an ENTRYPOINT: the node gives the command (`sh -c 'exec pavilion-live-agent'`), and an entrypoint would swallow it.
CMD ["/usr/local/bin/pavilion-live-agent"]
