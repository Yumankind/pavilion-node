# A test image for agent screens (node/src/screen.rs, stream.rs; docs/MACHINES.md §8, docs/STREAMS.md): a virtual
# display and a few X apps on Alpine, plus a STAND-IN `claude` (below), so a host role in it becomes ready and its
# turns draw something. Never an agent image: the stand-in does no work.
#   container build -t pavilion-screen-test:1 node/images/screen-test
# Used by the ignored test `screen::real` and by gate/test/e2e/streams-e2e.mjs.
FROM docker.io/library/alpine:3.22
RUN apk add --no-cache xvfb xterm font-dejavu xclock xeyes
COPY claude-standin.sh /usr/local/bin/claude
RUN chmod 755 /usr/local/bin/claude
