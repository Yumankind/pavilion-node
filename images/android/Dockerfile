# The worker image for Android builds (docs/APP-BUILDS.md §2): everything pavilion-dev:3 has (Claude Code, git, the
# broker's SSH door, pnpm, Chromium), plus a JDK, the Android SDK and Gradle, in the same Linux VM with no internet.
# A job builds the client's app with the project's own Gradle wrapper; every Maven repository the build declares goes
# through the job's package door (Google Maven, Maven Central, the Gradle plugin portal), which an Owner turns on per
# project. The release build is left unsigned: the job puts the .aab/.apk in the project's files and the Gate signs
# it with the client's upload key, which never comes into this VM.
#
# aapt2: Google publishes it for Linux only as an x86-64 program and this VM is arm64. On a Mac whose owner listed this
# image in the node's `rosetta_images`, the VM has Rosetta and aapt2 runs translated; elsewhere it runs under qemu-x86_64
# (`android.aapt2FromMavenOverride`, below). Everything else in an Android build is Java.
#
# Build it with node/images/android/build.sh: it checks disk first and puts the SDK's command-line tools and the
# licences already accepted on this Mac into the build context (sdkmanager then fetches the Linux packages, checked
# against Google's repository checksums; it never accepts a licence by itself).
ARG BASE=pavilion-dev:3
FROM ${BASE}
USER root

ENV DEBIAN_FRONTEND=noninteractive
# The JDK Gradle and the Android Gradle plugin run on (17: AGP 8 needs it), unzip, and what aapt2 needs to run here.
RUN dpkg --add-architecture amd64 \
 && apt-get update \
 && apt-get install -y --no-install-recommends openjdk-17-jdk-headless unzip curl qemu-user \
      libc6:amd64 libstdc++6:amd64 libgcc-s1:amd64 zlib1g:amd64 \
 && rm -rf /var/lib/apt/lists/*
ENV JAVA_HOME=/usr/lib/jvm/java-17-openjdk-arm64

# The Android SDK: platform 35 and build-tools 35.0.0, fetched by the SDK's own sdkmanager with the licences this Mac's
# owner accepted (copied, not accepted here; a licence nobody accepted makes the build fail).
ENV ANDROID_HOME=/opt/android-sdk ANDROID_SDK_ROOT=/opt/android-sdk
COPY cmdline-tools /opt/android-sdk/cmdline-tools/latest
COPY licenses /opt/android-sdk/licenses
ARG ANDROID_PLATFORM=35
ARG ANDROID_BUILD_TOOLS=35.0.0
RUN /opt/android-sdk/cmdline-tools/latest/bin/sdkmanager --sdk_root=/opt/android-sdk --install \
      "platforms;android-${ANDROID_PLATFORM}" "build-tools;${ANDROID_BUILD_TOOLS}" \
 && rm -rf /opt/android-sdk/.temp /root/.android/cache

# aapt2 for AGP 8.11.1, Google's own Linux build, its SHA-256 checked, run through qemu.
ARG AAPT2_VERSION=8.11.1-12782657
ARG AAPT2_SHA256=5ce2f1c4262b99174047f3d413816c57ceef5fb00a520264cf5ed564576bf250
RUN mkdir -p /opt/pavilion/aapt2 && cd /opt/pavilion/aapt2 \
 && curl -fsSLo a.jar "https://dl.google.com/dl/android/maven2/com/android/tools/build/aapt2/${AAPT2_VERSION}/aapt2-${AAPT2_VERSION}-linux.jar" \
 && echo "${AAPT2_SHA256}  a.jar" | sha256sum -c - \
 && unzip -q a.jar aapt2 NOTICE && rm a.jar && chmod 755 aapt2 \
 && printf '%s\n' '#!/bin/sh' \
      '# aapt2 is x86-64 only on Linux; this VM is arm64 (docs/APP-BUILDS.md §2). With Rosetta (the node passes --rosetta and' \
      '# PAVILION_ROSETTA=1 for an image its owner listed in rosetta_images) it runs as it is; otherwise through qemu.' \
      'if [ "${PAVILION_ROSETTA:-}" = 1 ]; then exec /opt/pavilion/aapt2/aapt2 "$@"; fi' \
      'exec qemu-x86_64 -L / /opt/pavilion/aapt2/aapt2 "$@"' > /usr/local/bin/aapt2 \
 && chmod 755 /usr/local/bin/aapt2 \
 && /usr/local/bin/aapt2 version

# Gradle 8.13, checked against its published SHA-256, also placed where the Gradle wrapper looks for 8.13 so a project's
# ./gradlew needs no download. Other versions come through the package door only if an Owner adds Gradle's
# distributions to it (not today): use 8.13, or the project's wrapper on a machine that has it.
ARG GRADLE_VERSION=8.13
ARG GRADLE_SHA256=20f1b1176237254a6fc204d8434196fa11a4cfb387567519c61556e8710aed78
ARG GRADLE_WRAPPER_DIR=5xuhj0ry160q40clulazy9h7d
RUN cd /tmp && curl -fsSLo g.zip "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" \
 && echo "${GRADLE_SHA256}  g.zip" | sha256sum -c - \
 && unzip -q g.zip -d /opt && ln -s /opt/gradle-${GRADLE_VERSION}/bin/gradle /usr/local/bin/gradle \
 && d=/home/agent/.gradle/wrapper/dists/gradle-${GRADLE_VERSION}-bin/${GRADLE_WRAPPER_DIR} && mkdir -p "$d" \
 && mv g.zip "$d/gradle-${GRADLE_VERSION}-bin.zip" && ln -s /opt/gradle-${GRADLE_VERSION} "$d/gradle-${GRADLE_VERSION}" \
 && touch "$d/gradle-${GRADLE_VERSION}-bin.zip.ok"

# Gradle for every job: the package door for every Maven repository, aapt2 through qemu, a daemon that fits the VM.
COPY pavilion-packages.gradle /home/agent/.gradle/init.d/pavilion-packages.gradle
COPY pavilion-put-build /usr/local/bin/pavilion-put-build
RUN printf '%s\n' \
      '# Cloud Pavilion (docs/APP-BUILDS.md §2): aapt2 runs through qemu; the VM has 4-8 GB, so Gradle keeps to 2 GB.' \
      'android.aapt2FromMavenOverride=/usr/local/bin/aapt2' \
      'org.gradle.jvmargs=-Xmx2g -Dfile.encoding=UTF-8' \
      'org.gradle.daemon=false' \
      'kotlin.compiler.execution.strategy=in-process' > /home/agent/.gradle/gradle.properties \
 && chown -R agent:agent /home/agent/.gradle /opt/android-sdk

USER agent
ENV PATH=/opt/android-sdk/platform-tools:/opt/android-sdk/cmdline-tools/latest/bin:$PATH \
    GRADLE_OPTS="-Dorg.gradle.daemon=false"
LABEL net.cloudpavilion.image="pavilion-android" net.cloudpavilion.toolchain="android"
