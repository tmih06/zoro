# syntax=docker/dockerfile:1
# zoro — containerized pentest harness: ompig-slim (pinned) + the zoro Go
# plugin + the full pentest toolchain, baked into one image. The host
# entrypoint (run.sh) starts this container and attaches you to ompig-slim
# inside it; the baked zoro plugin adds the pentest overlay to the normal
# harness, so nothing runs pentest commands from the host and no slash trigger exists.
#
# Build:
#   docker build -t zoro:latest .
#   docker build --build-arg OMPIG_SLIM_REF=v0.3.3-beta.776 -t zoro:latest .   # bump harness
#
# OMPIG_SLIM_REF defaults to v0.3.3-beta.776 — the pinned ompig-slim pre-release.
# The image consumes that release's official checksum-verified artifact
# instead of rebuilding ompig-slim from source; the zoro extension is then
# built against the SDK staged by the exact same binary.

# ---------------------------------------------------------------------------
# Stage 0a: download and verify the pinned ompig-slim release binary, then
# stage the PiG SDK with that exact binary for the extension build.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS ompig-fetch
SHELL ["/bin/bash", "-c"]
ARG OMPIG_SLIM_REF=v0.3.3-beta.776
ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/fetch-ompig-release.sh /tmp/fetch-ompig-release.sh
RUN /tmp/fetch-ompig-release.sh \
    "$OMPIG_SLIM_REF" "${TARGETARCH:-$(dpkg --print-architecture)}" \
    /out/ompig-slim /sdkhome

# ---------------------------------------------------------------------------
# Stage 0b: build the zoro extension binary against the staged SDK of the
# exact ompig-slim ref above (the binary is a standalone PiG extension).
# ---------------------------------------------------------------------------
FROM golang:1.27-bookworm AS zoro-build
SHELL ["/bin/bash", "-c"]
COPY --from=ompig-fetch /sdkhome/state/pigsdk /pigsdk
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -euo pipefail; \
    sdk="$(ls -d /pigsdk/sdk-* | head -1)"; \
    printf '\nreplace github.com/MichaelKinsy/PiG/extensions/sdk => %s\n' "$sdk" >> go.mod; \
    printf '\nreplace github.com/MichaelKinsy/PiG/extensions/sdk => %s\n' "$sdk" >> cmd/zoro/go.mod; \
    cd cmd/zoro && CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=mod go build -trimpath -ldflags="-s -w" -o /out/zoro .

# Stage 1: fetch — download upstream release binaries for the target arch.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS fetch

ARG TARGETARCH

# Pinned upstream release tags (verified against GitHub releases).
ARG NUCLEI_VER=3.11.1
ARG SUBFINDER_VER=2.16.0
ARG KATANA_VER=1.7.0
ARG NAABU_VER=2.6.1
ARG HTTPX_VER=1.12.0
ARG DNSX_VER=1.3.1
ARG INTERACTSH_VER=1.3.1
ARG UNCOVER_VER=1.2.1
ARG FEROXBUSTER_VER=2.13.1
ARG ASTGREP_VER=0.45.3
ARG GITLEAKS_VER=8.30.1
ARG TRUFFLEHOG_VER=3.97.5
ARG TRIVY_VER=0.74.0
ARG HURL_VER=8.0.1
ARG AMASS_VER=5.1.1
ARG DALFOX_VER=3.2.3
ARG X8_VER=4.3.0
ARG RUSTSCAN_VER=2.4.1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip binutils \
    && rm -rf /var/lib/apt/lists/*

SHELL ["/bin/bash", "-c"]

RUN set -euo pipefail; \
    mkdir -p /out /debs; \
    # Per-ecosystem arch spellings. TARGETARCH is amd64|arm64 under buildx;
    # fall back to dpkg for plain `docker build`.
    ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$ARCH" in \
      amd64) PD=amd64;   FEROX=x86_64;  TRIPLE=x86_64-unknown-linux-gnu; GL=x64;   TR=64bit; HURL=amd64; AM=amd64; DL=x86_64;  X8=1 ;; \
      arm64) PD=arm64;   FEROX=aarch64; TRIPLE=aarch64-unknown-linux-gnu; GL=arm64; TR=ARM64; HURL=arm64; AM=arm64; DL=aarch64; X8=0 ;; \
      *) echo "unsupported arch: $ARCH" >&2; exit 1 ;; \
    esac; \
    \
    dl() { curl -fSL --retry 3 --connect-timeout 20 -o "$1" "$2"; }; \
    # ProjectDiscovery tools: <name>_<ver>_linux_<arch>.zip, binary at zip root.
    pd() { dl /tmp/pd.zip "https://github.com/projectdiscovery/$1/releases/download/v$2/$1_${2}_linux_${PD}.zip"; \
           unzip -o -j /tmp/pd.zip "$1" -d /out; }; \
    pd nuclei            "$NUCLEI_VER"; \
    pd subfinder         "$SUBFINDER_VER"; \
    pd katana            "$KATANA_VER"; \
    pd naabu             "$NAABU_VER"; \
    pd httpx             "$HTTPX_VER"; \
    pd dnsx              "$DNSX_VER"; \
    pd uncover           "$UNCOVER_VER"; \
    dl /tmp/i.zip "https://github.com/projectdiscovery/interactsh/releases/download/v${INTERACTSH_VER}/interactsh-client_${INTERACTSH_VER}_linux_${PD}.zip"; \
    unzip -o -j /tmp/i.zip interactsh-client -d /out; \
    \
    # feroxbuster: <arch>-linux-feroxbuster.zip
    dl /tmp/f.zip "https://github.com/epi052/feroxbuster/releases/download/v${FEROXBUSTER_VER}/${FEROX}-linux-feroxbuster.zip"; \
    unzip -o -j /tmp/f.zip feroxbuster -d /out; \
    \
    # ast-grep: app-<triple>.zip ships `sg` (and `ast-grep` on recent releases)
    dl /tmp/sg.zip "https://github.com/ast-grep/ast-grep/releases/download/${ASTGREP_VER}/app-${TRIPLE}.zip"; \
    unzip -o /tmp/sg.zip -d /tmp/sg; \
    install -m755 /tmp/sg/sg /out/sg; \
    [ -f /tmp/sg/ast-grep ] && install -m755 /tmp/sg/ast-grep /out/ast-grep || ln -sf sg /out/ast-grep; \
    \
    # tarballs: extract, then locate the binary by name.
    tgz() { dl /tmp/t.tgz "$2"; mkdir -p /tmp/t; tar -xzf /tmp/t.tgz -C /tmp/t; \
            install -m755 "$(find /tmp/t -name "$1" -type f | head -1)" /out/"$1"; rm -rf /tmp/t /tmp/t.tgz; }; \
    tgz gitleaks   "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VER}/gitleaks_${GITLEAKS_VER}_linux_${GL}.tar.gz"; \
    tgz trufflehog "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VER}/trufflehog_${TRUFFLEHOG_VER}_linux_${PD}.tar.gz"; \
    tgz trivy      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VER}/trivy_${TRIVY_VER}_Linux-${TR}.tar.gz"; \
    tgz amass      "https://github.com/owasp-amass/amass/releases/download/v${AMASS_VER}/amass_linux_${AM}.tar.gz"; \
    tgz dalfox     "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VER}/dalfox-v${DALFOX_VER}-linux-${DL}.tar.gz"; \
    \
    # hurl: official .deb (installed in the final stage so apt resolves libcurl).
    dl "/debs/hurl_${HURL_VER}_${HURL}.deb" "https://github.com/Orange-OpenSource/hurl/releases/download/${HURL_VER}/hurl_${HURL_VER}_${HURL}.deb"; \
    \
    # rustscan: amd64 ships a .deb (installed in final stage); arm64 ships a
    # zipped binary — install it directly into /out.
    if [ "$ARCH" = "amd64" ]; then \
      dl /tmp/rustscan.zip "https://github.com/bee-san/RustScan/releases/download/${RUSTSCAN_VER}/rustscan.deb.zip"; \
      unzip -o /tmp/rustscan.zip -d /tmp/rustscan; \
      cp /tmp/rustscan/*.deb "/debs/rustscan_${RUSTSCAN_VER}_amd64.deb"; \
    else \
      dl /tmp/rustscan.zip "https://github.com/bee-san/RustScan/releases/download/${RUSTSCAN_VER}/aarch64-linux-rustscan.zip"; \
      unzip -o -j /tmp/rustscan.zip -d /tmp/rustscan; \
      install -m755 "$(find /tmp/rustscan -name 'rustscan*' -type f | head -1)" /out/rustscan; \
    fi; \
    \
    # x8: upstream ships linux amd64 only — warn-and-continue on arm64.
    if [ "$X8" = "1" ]; then \
      dl /tmp/x8.gz "https://github.com/Sh1Yo/x8/releases/download/v${X8_VER}/x86_64-linux-x8.gz"; \
      gunzip -c /tmp/x8.gz > /out/x8 && chmod 755 /out/x8; \
    else \
      echo "::warning::x8 has no linux/arm64 release — skipping" >&2; \
    fi; \
    \
    strip /out/* 2>/dev/null || true; \
    ls -la /out

# ---------------------------------------------------------------------------
# Stage 2: gobuild — Go tools without usable release binaries.
# ---------------------------------------------------------------------------
FROM golang:1.27-bookworm AS gobuild

ARG TARGETARCH
ENV CGO_ENABLED=0 GOOS=linux GOBIN=/out

SHELL ["/bin/bash", "-c"]

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -euo pipefail; \
    export GOARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    mkdir -p /out; \
    printf '%s\n' \
      'github.com/tomnomnom/anew@v0.1.1' \
      'github.com/tomnomnom/qsreplace@v0.0.3' \
      'github.com/tomnomnom/unfurl@v0.4.3' \
      'github.com/tomnomnom/waybackurls@v0.1.0' \
      'github.com/lc/gau/v2/cmd/gau@v2.2.4' \
      'github.com/Emoe/kxss@v0.0.0-20260531193025-acb2dc76e840' \
      'github.com/hakluke/hakrawler@v0.0.0-20260805040537-52a16fe61bd1' \
      'github.com/tomnomnom/assetfinder@v0.1.1' \
      | xargs -n 1 -P 4 go install -trimpath -ldflags='-s -w'; \
    ls -la /out

# ---------------------------------------------------------------------------
# Stage 3: wpscan — build the gem against Debian's ruby so the ABI matches.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS wpscan

ARG WPSCAN_VER=3.8.28
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ruby ruby-dev build-essential libcurl4-openssl-dev libffi-dev \
       libxml2-dev libxslt1-dev zlib1g-dev \
    && gem install wpscan -v "$WPSCAN_VER" --no-document --bindir /usr/local/bin \
    && rm -rf /var/lib/apt/lists/* /var/lib/gems/3.1.0/cache \
       /var/lib/gems/3.1.0/doc /var/lib/gems/3.1.0/build_info

# ---------------------------------------------------------------------------
# Stage 3b: jre — patator's keystore_pass module only needs `keytool`; build a
# minimal Java runtime instead of shipping Debian's full desktop-capable JRE.
# The JDK and build dependencies stay in this disposable stage.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS jre-build

RUN apt-get update \
    && apt-get install -y --no-install-recommends openjdk-17-jdk-headless binutils \
    && jlink --add-modules java.base,jdk.crypto.ec \
       --strip-debug --no-man-pages --no-header-files --compress=2 \
       --output /jre \
    && /jre/bin/keytool -genkeypair -alias zoro-jre-test -keyalg EC \
       -groupname secp256r1 -dname CN=zoro -storetype PKCS12 \
       -keystore /tmp/zoro-jre-test.p12 -storepass changeit \
       -keypass changeit -validity 1 >/dev/null 2>&1 \
    && rm -f /tmp/zoro-jre-test.p12 \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# Stage 4: pipbuild — Python tools in a venv, built with a full toolchain.
# Some deps (aardwolf, netifaces) need rustc/gcc — keep them out of the
# final image by building here and copying the venv.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS pipbuild
ARG RUST_TOOLCHAIN=1.100.1

ENV PIP_BREAK_SYSTEM_PACKAGES=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       python3 python3-pip python3-venv python3-dev \
       build-essential pkg-config libffi-dev libssl-dev git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# aardwolf (NetExec dep) needs rustc >=1.74; bookworm ships 1.63 — use rustup.
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain "$RUST_TOOLCHAIN"
ENV PATH="/root/.cargo/bin:$PATH"

# Strip Python native extensions after installation, but not semgrep-core:
# strip rewrites its OCaml runtime symbol table badly enough that semgrep exits 127.
COPY sandbox/tools-pip.txt /tmp/
RUN --mount=type=cache,target=/root/.cache/pip \
    python3 -m venv /opt/venv \
    && /opt/venv/bin/pip3 install -r /tmp/tools-pip.txt \
    && find /opt/venv -type d -name __pycache__ -prune -exec rm -rf {} + \
    && find /opt/venv -type f -name '*.a' -delete \
    && { find /opt/venv -type f -name '*.so' -print0 \
         | xargs -0 -r strip --strip-unneeded 2>/dev/null || true; } \
    && rm -f /tmp/tools-pip.txt

# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Final image: pentest toolchain (stages above) + the
# pinned ompig-slim binary + the zoro plugin, pre-installed.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim

ARG OMPIG_SLIM_REF=v0.3.3-beta.776
ARG JWT_TOOL_COMMIT=3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b
ARG NIKTO_COMMIT=312645d873478a77986627ab1fc8cffe595e85d4
ARG ENUM4LINUX_COMMIT=0a5b7d48a97bbda648aaf7ace47a9e4f736ef8d7
ARG EXPLOITDB_COMMIT=37cb0cf60d9e14c27cef988c89ce9dc61fb9210a
ARG SECLISTS_COMMIT=91d72945791b7f544a88b0a2a96f702fcc9abe79
ENV DEBIAN_FRONTEND=noninteractive

# Manifest-driven apt install: comments/blank lines stripped, one layer.
# patator is extracted (not dpkg-installed) because its Debian package depends
# on the full GUI-capable default-jre merely to provide `keytool`; the image
# supplies a minimal headless jlink runtime instead. Its other dependencies are
# explicit in tools-apt.txt, so no dependency is silently dropped.
COPY sandbox/tools-apt.txt /tmp/
RUN --mount=type=bind,from=fetch,source=/debs,target=/tmp/debs \
    grep -v '^\s*#' /tmp/tools-apt.txt | grep -v '^\s*$' | tr '\n' ' ' > /tmp/apt.list \
    && apt-get update \
    && xargs -a /tmp/apt.list apt-get install -y --no-install-recommends \
    && apt-get install -y --no-install-recommends /tmp/debs/*.deb \
    && (cd /tmp && apt-get download patator) \
    && mkdir /tmp/patator-pkg \
    && dpkg-deb -x /tmp/patator_*.deb /tmp/patator-pkg \
    && install -m 0755 /tmp/patator-pkg/usr/bin/patator /usr/local/bin/patator \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /tmp/apt.list /tmp/tools-apt.txt \
       /tmp/patator_*.deb /tmp/patator-pkg

# Python tools come from the pipbuild venv; compilers and headers stay in the
# disposable build stage.
# PATH puts /usr/local/bin first so ProjectDiscovery's httpx (copied there
# below) wins over the pip httpx console script of the same name; venv-only
# tools (semgrep, netexec, …) still resolve from /opt/venv/bin.
COPY --from=pipbuild /opt/venv /opt/venv
ENV PATH="/usr/local/bin:/opt/venv/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin" \
    PYTHONDONTWRITEBYTECODE=1 \
    SCAN_DIR=/workspace

# jwt_tool is a single-script repo (no packaging): pinned archive + venv wrapper.
RUN mkdir -p /opt/jwt_tool \
    && curl -fsSL --retry 3 -o /tmp/jwt-tool.tar.gz \
       "https://github.com/ticarpi/jwt_tool/archive/${JWT_TOOL_COMMIT}.tar.gz" \
    && tar -xzf /tmp/jwt-tool.tar.gz --strip-components=1 -C /opt/jwt_tool \
    && rm /tmp/jwt-tool.tar.gz \
    && /opt/venv/bin/pip3 install -r /opt/jwt_tool/requirements.txt \
    && printf '#!/bin/sh\nexec /opt/venv/bin/python3 /opt/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool \
    && chmod +x /usr/local/bin/jwt_tool \
    && find /opt/venv -type d -name __pycache__ -prune -exec rm -rf {} +

# tempmail — disposable-inbox CLI (mail.tm / tempmail.lol / driftz.net).
COPY sandbox/tempmail.py /usr/local/bin/tempmail
RUN chmod 755 /usr/local/bin/tempmail

# nikto (perl), enum4linux (perl), exploitdb (searchsploit + CSV db).
# Pinned archives keep the image reproducible and avoid shipping git metadata.
RUN set -e; \
    fetch_repo() { \
      mkdir -p "$2"; \
      curl -fsSL --retry 3 -o /tmp/repo.tar.gz "$1"; \
      tar -xzf /tmp/repo.tar.gz --strip-components=1 -C "$2"; \
      rm /tmp/repo.tar.gz; \
    }; \
    fetch_repo "https://github.com/sullo/nikto/archive/${NIKTO_COMMIT}.tar.gz" /opt/nikto; \
    printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto; \
    chmod +x /usr/local/bin/nikto; \
    fetch_repo "https://github.com/CiscoCXSecurity/enum4linux/archive/${ENUM4LINUX_COMMIT}.tar.gz" /opt/enum4linux; \
    printf '#!/bin/sh\nexec perl /opt/enum4linux/enum4linux.pl "$@"\n' > /usr/local/bin/enum4linux; \
    chmod +x /usr/local/bin/enum4linux; \
    fetch_repo "https://gitlab.com/exploit-database/exploitdb/-/archive/${EXPLOITDB_COMMIT}/exploitdb-${EXPLOITDB_COMMIT}.tar.gz" /opt/exploitdb; \
    ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit; \
    printf 'files_array[0]="/opt/exploitdb/files_exploits.csv"\npath_array[0]="/opt/exploitdb"\ngitpath="/opt/exploitdb"\n' > /etc/searchsploit.rc

# Wordlists (SecLists subsets) for gobuster/feroxbuster/ffuf.
RUN mkdir -p /opt/wordlists /usr/share/wordlists/dirb /usr/share/wordlists/dns; \
    dl() { curl -fSL --retry 3 -o "/opt/wordlists/$1" "$2"; }; \
    dl common.txt                    https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/Discovery/Web-Content/common.txt; \
    dl raft-small-directories.txt    https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/Discovery/Web-Content/raft-small-directories.txt; \
    dl raft-small-words.txt          https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/Discovery/Web-Content/raft-small-words.txt; \
    dl subdomains-top1million-5000.txt https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/Discovery/DNS/subdomains-top1million-5000.txt; \
    ln -sf /opt/wordlists/common.txt /usr/share/wordlists/dirb/common.txt; \
    ln -sf /opt/wordlists/subdomains-top1million-5000.txt /usr/share/wordlists/dns/subdomains-top1million-5000.txt; \
    for f in /opt/wordlists/*.txt; do ln -sf "$f" "/usr/share/wordlists/$(basename "$f")"; done

# Downloaded + compiled binaries land last so /usr/local/bin/httpx (the
# ProjectDiscovery CLI) wins over anything pip may have placed there.
COPY --from=fetch /out/ /usr/local/bin/
COPY --from=gobuild /out/ /usr/local/bin/
COPY --from=wpscan /var/lib/gems /var/lib/gems
COPY --from=wpscan /usr/local/bin/ /usr/local/bin/
COPY --from=jre-build /jre /opt/zoro-jre
RUN ln -sf /opt/zoro-jre/bin/java /usr/local/bin/java \
    && ln -sf /opt/zoro-jre/bin/keytool /usr/local/bin/keytool

# --- zoro bake: harness binary + plugin + baked role config ----------------
RUN groupadd -r agent && useradd -m -g agent -d /home/agent agent
COPY --from=ompig-fetch /out/ompig-slim /usr/local/bin/ompig-slim
COPY --from=zoro-build /out/zoro /opt/zoro/zoro
COPY scripts/zoro_runtime.py /opt/zoro/zoro-runtime.py
COPY scripts/agent_assets.py /opt/zoro/agent-assets.py
COPY internal/prompt/assets /opt/zoro/assets
COPY docker/zoro-entrypoint.sh /usr/local/bin/zoro-entrypoint
RUN chmod 755 /usr/local/bin/zoro-entrypoint /opt/zoro/zoro /usr/local/bin/ompig-slim \
    && printf '#!/bin/sh\nexec /opt/venv/bin/python3 /opt/zoro/zoro-runtime.py "$@"\n' > /usr/local/bin/zoro-tool \
    && printf '#!/bin/sh\nexec /opt/venv/bin/python3 /opt/zoro/agent-assets.py --asset-root /opt/zoro/assets "$@"\n' > /usr/local/bin/zoro-install-assets \
    && chmod 755 /usr/local/bin/zoro-tool /usr/local/bin/zoro-install-assets \
    && mkdir -p /workspace /tmp/zoro-scratch \
    && chmod 1777 /tmp/zoro-scratch \
    && HOME=/home/agent zoro-install-assets \
    && HOME=/home/agent ompig-slim install /opt/zoro/zoro \
    && chown -R agent:agent /home/agent /workspace /tmp/zoro-scratch

# Labels live after the filesystem mutations so metadata-only updates do not
# invalidate the expensive toolchain layers.
LABEL org.opencontainers.image.title="zoro" \
      org.opencontainers.image.description="Containerized ompig-slim adversarial security-testing harness" \
      org.opencontainers.image.source="https://github.com/tmih06/zoro" \
      com.zoro.ompig-slim-ref="${OMPIG_SLIM_REF}"

USER agent
ENV HOME=/home/agent
WORKDIR /workspace
ENTRYPOINT ["zoro-entrypoint"]
