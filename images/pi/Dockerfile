# The agents' image with Pi (earendil-works/pi), the default tool for a member's own OpenRouter, Overblast or custom key
# (docs/WORK-ROUTING.md §21f). It is `pavilion-dev:4` as it is on this computer (the same pinned Claude Code, Codex and
# Gemini tools) plus Pi, so it gets a tag of its own, `pavilion-dev:5`, and computers with only :4 go on as before.
# Pi is the official package, unmodified, from the lock file beside this one: every package is checked against its
# SHA-512, and none runs an install script. Its models.json is written per job (one provider: the broker's address and a
# placeholder key); nothing of a member's is baked in.
#
# Build it with `node/images/pi/build.sh`. The node uses it for Pi work only, and offers Pi only where it is.
FROM pavilion-dev:4
USER root
COPY package.json package-lock.json /opt/pavilion/pi/
RUN cd /opt/pavilion/pi \
 && npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
 && npm cache clean --force \
 && ln -s /opt/pavilion/pi/node_modules/.bin/pi /usr/local/bin/pi
USER agent
LABEL pavilion.image="agent-dev" pavilion.image.version="5" pavilion.image.harnesses="claude-code,codex,gemini-cli,pi" pavilion.image.tools="pnpm,chromium"
