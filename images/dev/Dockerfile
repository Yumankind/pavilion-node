# The worker image for agent jobs on a member's own machine (docs/MACHINES.md §5c): Claude Code — and the Codex CLI and
# the Gemini CLI, for work on a member's own Codex or Gemini slot (docs/WORK-ROUTING.md §9) — in a Linux VM (Apple
# `container` on a Mac, Podman + krun/gVisor on Linux) that clones a repository over SSH through the job's broker, works
# on a task/* branch, and pushes it. Nothing here holds a secret: the model token is a placeholder the Gate replaces,
# and the deploy key stays in the Gate's SSH proxy.
#
# The VM has no general internet (only the broker's explicit secret form, SSH, the media doors and, where an Owner turned
# it on for the project, the package door to npm: docs/MACHINES.md §5f). The Gate's node_modules are baked in below, so
# work on Cloud Pavilion itself needs no registry; a client's web app installs its own through the package door.
#
# Version 3 (2 Dec 2026, web apps): pnpm for every job, not only the Gate's dependencies; Chromium and fonts, so an agent
# can take screenshots of what it built (`chromium --headless --screenshot`, or puppeteer-core/playwright-core from the
# package door pointed at /usr/bin/chromium; neither downloads a browser of its own here).
#
# A computer without it builds it at the first sign-in (`pavilion-node agent-image`, node/src/agent_image.rs), with the
# versions pinned below: plan_box.rs was proved with them. Inside this repository, build it with `node/images/dev/build.sh` (it checks disk first, and builds from a small context holding only this file
# and the Gate's package.json and pnpm-lock.yaml).
# The node looks for `pavilion-dev:3`, then `:2` (or `agent_image` in its config.json; an older `pavilion-dev:1` is used
# for Claude work only) and reports `agent-jobs` and `agent-jobs:<harness>` for each CLI below once it is there.
FROM docker.io/library/node:24-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
# git and ssh for the repository; nc for the ProxyCommand to the broker; coreutils' timeout; the small tools agents reach for.
# Chromium (headless, for screenshots of a built web app) with fonts for Latin scripts and emoji (CJK fonts left out for size).
RUN apt-get update \
 && apt-get install -y --no-install-recommends git openssh-client ca-certificates netcat-openbsd coreutils procps \
      ripgrep jq less python3 curl \
      chromium fonts-liberation fonts-noto-core fonts-noto-color-emoji \
 && rm -rf /var/lib/apt/lists/*
# Browser tools find this one and download none of their own (there is no route to their download hosts anyway).
ENV CHROME_PATH=/usr/bin/chromium \
    PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium \
    PUPPETEER_SKIP_DOWNLOAD=1 \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1

# Claude Code, the official package, unmodified. Its sign-in is never baked in.
ARG CLAUDE_CODE_VERSION=2.1.334
RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" && npm cache clean --force

# The Codex CLI and the Gemini CLI, the official packages, unmodified. Neither sign-in is baked in: a plan is
# signed in inside its own VM (docs/SUBSCRIPTIONS.md), and an API key is added by the node's broker on the way out. 0.153.4 and 0.54.4 are the versions whose endpoints were checked.
ARG CODEX_VERSION=0.153.4
ARG GEMINI_CLI_VERSION=0.54.4
RUN npm install -g "@openai/codex@${CODEX_VERSION}" "@google/gemini-cli@${GEMINI_CLI_VERSION}" && npm cache clean --force

# pnpm for every job (a client's web app is often a pnpm project): installed here, so corepack never has to fetch it.
ARG PNPM_VERSION=11.9.0
RUN npm install -g "pnpm@${PNPM_VERSION}" && npm cache clean --force

# A screenshot in one line, for an agent and for people reading its log: pavilion-shot <url> <out.png> [WxH]
RUN printf '%s\n' '#!/bin/sh' \
      'set -eu' \
      'u=${1:?usage: pavilion-shot <url> <out.png> [WIDTHxHEIGHT]} o=${2:?usage: pavilion-shot <url> <out.png> [WIDTHxHEIGHT]} s=${3:-1280x800}' \
      'exec chromium --headless=new --no-sandbox --disable-gpu --hide-scrollbars --no-first-run --no-default-browser-check \' \
      '  --window-size="$(echo "$s" | tr x ,)" --screenshot="$o" -- "$u"' > /usr/local/bin/pavilion-shot \
 && chmod 755 /usr/local/bin/pavilion-shot

# The Gate's dependencies, installed from its lock file, so `npx vitest run` and `npx tsc` work with no registry. The
# job script links gate/node_modules here when the repository's lock file matches this one (lock.sha256).
# The Gate is a pnpm project (gate/pnpm-lock.yaml, lockfile v9), so its dependencies are installed with pnpm, pinned.
# pnpm-workspace.yaml says which dependencies may run install scripts (esbuild, workerd); pnpm 11 refuses without it.
# Built outside Cloud Pavilion's repository, the three files are empty and this step installs nothing.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml /opt/pavilion/gate-deps/
RUN if [ -s /opt/pavilion/gate-deps/pnpm-lock.yaml ]; then \
      cd /opt/pavilion/gate-deps \
      && pnpm install --frozen-lockfile \
      && pnpm store prune \
      && npm cache clean --force \
      && sha256sum pnpm-lock.yaml | cut -d' ' -f1 > lock.sha256; \
    fi

# A non-root user does the work. (The base image's `node` user is uid 1000; this one is separate.)
RUN useradd --create-home --uid 1001 --shell /bin/bash agent \
 && mkdir -p /work \
 && chown agent:agent /work \
 && chown -R agent:agent /opt/pavilion/gate-deps
USER agent
ENV HOME=/home/agent \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    DISABLE_AUTOUPDATER=1 \
    IS_SANDBOX=1
WORKDIR /work
LABEL pavilion.image="agent-dev" pavilion.image.version="4" pavilion.image.harnesses="claude-code,codex,gemini-cli" pavilion.image.tools="pnpm,chromium"
CMD ["sleep", "infinity"]
