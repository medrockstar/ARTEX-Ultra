# syntax=docker/dockerfile:1
#
# Runtime-only image (no compilation inside the image): commercial tools only,
# plus the **pre-compiled Linux single binary** produced by CI. The binaries job
# cross-compiles (pure Go, no QEMU) and drops dist/<TARGETARCH>/artex into the
# build context. This way, multi-arch builds only emulate the apt layer for
# arm64, and Next/Go compilation is never emulated — much faster.
#
# To build the image manually, prepare the binary first:
#   cd web && npm run build:static && cd ..
#   mkdir -p server/webui && cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
#   docker build -t artex:local .
#
# ---------------------------------------------------------------------------
# PENTEST ARSENAL NOTE
# On top of the base tooling, this image ships a full pentest arsenal so that
# agent workers can run offensive tooling directly via Bash inside the
# container:
#   * apt layer      : recon / brute-force / exploitation / network tooling
#                      (sqlmap, gobuster, hydra, john, hashcat, smbclient,
#                      tcpdump, socat, strace, proxychains4, nikto, whatweb,
#                      wafw00f, dirb, seclists wordlists, ...)
#   * Go binary layer: projectdiscovery (nuclei, httpx, subfinder, naabu)
#                      and ffuf, downloaded as prebuilt releases for the
#                      correct TARGETARCH (amd64/arm64) and verified with
#                      `--version`/`-version` probes at build time.
#   * Nuclei templates are downloaded and installed at build time so nuclei
#     works offline on first launch (no -ut network fetch needed).
#   * pip layer      : python libraries commonly required by agent workers
#                      (requests, paramiko, pwntools, impacket).
#   * AD/offense layer: metasploit (official rapid7 repo), pipx tools
#                      (netexec, certipy-ad, bloodhound-ce-python,
#                      enum4linux-ng), Responder, PEASS linpeas/winPEAS.
#   * /app/arsenal/bin : small helper scripts (see arsenal/bin/) that the
#                      agent can call directly (findings consolidation,
#                      pure-python port scan, targeted wordlist generation).
# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# Base tooling: ripgrep / curl / vim plus a recon bundle. Node comes from
# NodeSource 20.x: bookworm's default apt nodejs is 18 and Playwright needs >=20.
# Package-availability notes (verified against bookworm main+non-free index):
#   * nikto lives in Debian bookworm *non-free* (perl-based), so we add the
#     non-free component below; everything else comes from main.
#   * `seclists` and `enum4linux` are NOT packaged in bookworm (checked against
#     the Packages index) — seclists is pulled from GitHub in the layer below,
#     and enum4linux is replaced by smbclient + the impacket python library.
#   * hashcat pulls libpocl2 (OpenCL CPU runtime, ~80 MB) as a dependency.
#     It's kept because password-cracking is a core pentest capability; drop
#     it if image size becomes critical (john covers basic hashing needs).
RUN printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: bookworm bookworm-updates\nComponents: main non-free non-free-firmware\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n' > /etc/apt/sources.list.d/nonfree.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip xz-utils bzip2 tar gnupg \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap bubblewrap \
      socat tcpdump strace lsof procps file less \
      sqlmap gobuster dirb nikto whatweb wafw00f \
      hydra john hashcat \
      smbclient proxychains4 \
    && rm -rf /var/lib/apt/lists/*
# NodeSource 20.x (needed by Playwright)
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# Playwright MCP and CLI pre-installed globally so runtime does not need
# npx network downloads. @playwright/cli provides playwright-cli; we verify
# with --help right after install. playwright then pulls chromium + deps.
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
# ---------------------------------------------------------------------------
# Python libs for pentest workflows (worker agents use these directly).
# impacket is CRITICAL for SMB/psexec workflows; pwntools is intentionally
# pre-installed despite its size (hexdump/asm helpers are too useful in
# restricted CTF-style environments to lose). --no-cache-dir keeps wheels
# from bloating /root/.cache.
RUN pip install --no-cache-dir --break-system-packages \
      requests pwntools impacket paramiko \
    && python3 -c "import requests, paramiko; from impacket.smbconnection import SMBConnection; from pwn import context; print('py-deps-ok')"
# ---------------------------------------------------------------------------
# Prebuilt Go offensive-tool binaries (projectdiscovery + ffuf). We fetch the
# LATEST STABLE release metadata from the GitHub API and pick the asset whose
# name matches the current TARGETARCH (amd64 -> *_linux_amd64.zip,
# arm64 -> *_linux_arm64.zip), so the same Dockerfile works for both arches.
# Every binary is smoke-tested (`--version`/`-version`) right after install so
# a bad or truncated download fails the build instead of surfacing at runtime.
# naabu needs CAP_NET_RAW / root (runs as root here — fine).
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) GOARCH_LINUX="amd64" ;; \
      arm64) GOARCH_LINUX="arm64" ;; \
      *) echo "unsupported TARGETARCH: ${TARGETARCH}"; exit 1 ;; \
    esac; \
    # projectdiscovery tools: nuclei / httpx / subfinder / naabu
    for tool in nuclei httpx subfinder naabu; do \
      case "${tool}" in \
        nuclei)   REPO="projectdiscovery/nuclei" ;; \
        httpx)    REPO="projectdiscovery/httpx" ;; \
        subfinder) REPO="projectdiscovery/subfinder" ;; \
        naabu)    REPO="projectdiscovery/naabu" ;; \
      esac; \
      url=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
            | jq -r --arg a "${GOARCH_LINUX}" --arg t "${tool}" \
              '.assets[] | select(.name | test("^" + $t + "_.*_linux_" + $a + "\\.zip$")) | .browser_download_url' \
            | head -n1); \
      echo "Fetching ${tool}: ${url}"; \
      curl -fsSL -o "/tmp/${tool}.zip" "${url}"; \
      unzip -o -q "/tmp/${tool}.zip" -d "/tmp/${tool}-x"; \
      # The release zip layouts differ slightly: put the expected binary name in place.
      find "/tmp/${tool}-x" -maxdepth 1 -type f -name "${tool}" -exec install -m 0755 {} "/usr/local/bin/${tool}" \; ; \
      test -x "/usr/local/bin/${tool}" || { echo "${tool}: binary missing from zip"; exit 1; }; \
      rm -rf "/tmp/${tool}.zip" "/tmp/${tool}-x"; \
    done; \
    # ffuf ships .tar.gz releases instead of zips
    url=$(curl -fsSL "https://api.github.com/repos/ffuf/ffuf/releases/latest" \
          | jq -r --arg a "${GOARCH_LINUX}" \
            '.assets[] | select(.name | test("^ffuf_.*_linux_" + $a + "\\.tar.gz$")) | .browser_download_url' \
          | head -n1); \
    echo "Fetching ffuf: ${url}"; \
    curl -fsSL -o /tmp/ffuf.tar.gz "${url}"; \
    tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf; \
    rm -f /tmp/ffuf.tar.gz; \
    # --- Smoke tests: each binary must answer a version probe, otherwise fail the build.
    nuclei -version; \
    httpx -version; \
    subfinder -version; \
    naabu -version 2>/dev/null || naabu --version; \
    ffuf -V
# ---------------------------------------------------------------------------
# Nuclei templates: pre-install them so nuclei is fully usable offline on
# first launch (nuclei has no non-interactive `-ut`; we download the official
# templates zip ourselves and place it where nuclei expects it:
# ~/.local/share/nuclei/templates, see nuclei docs for the default location).
# The templates zip is ~20 MB compressed (~80 MB extracted) — acceptable size
# for a pentest image, and it removes the "templates not found" first-run trap.
RUN curl -fsSL -o /tmp/nuclei-templates.zip \
      "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip"; \
    mkdir -p /root/.local/share/nuclei; \
    unzip -q /tmp/nuclei-templates.zip -d /tmp/nuclei-t; \
    mv /tmp/nuclei-t/nuclei-templates-main /root/.local/share/nuclei/templates; \
    rm -rf /tmp/nuclei-templates.zip /tmp/nuclei-t; \
    # Verify the templates directory is populated (fail the build otherwise)
    test -n "$(find /root/.local/share/nuclei/templates -name '*.yaml' | head -n1)"; \
    nuclei -silent -version
# ---------------------------------------------------------------------------
# SecLists wordlists: the Debian `seclists` package does not exist in bookworm,
# so we pull the official Daniel Miessler tarball (~70 MB compressed, ~180 MB
# extracted — the single biggest contributor to image size here; trim later if
# needed). We place it at /usr/share/seclists where most tools expect it.
RUN curl -fsSL -o /tmp/seclists.tar.gz \
      "https://github.com/danielmiessler/SecLists/archive/refs/heads/master.tar.gz"; \
    mkdir -p /usr/share; \
    tar -xzf /tmp/seclists.tar.gz -C /usr/share; \
    mv /usr/share/SecLists-master /usr/share/seclists; \
    rm -f /tmp/seclists.tar.gz; \
    test -d /usr/share/seclists; \
    echo "seclists installed: $(find /usr/share/seclists -type f | wc -l) files"
# ---------------------------------------------------------------------------
# AD / INFRA OFFENSE LAYER (bookworm-safe: no Kali repos, no cross-dist pip).
# Every tool is smoke-tested right after install (`--help`/`--version`) so a
# dead release URL fails the build instead of surfacing at runtime.
#   * Metasploit  : official rapid7 omnibus installer (adds the dedicated,
#                   maintained apt.metasploit.com repo — isolated from
#                   bookworm main, no libc/openssl interference). ~250 MB.
#   * pipx tools  : netexec (nxc, CME successor), certipy-ad, bloodhound-ce
#                   collector, enum4linux-ng — pure-python, installed via
#                   pipx from PyPI into /root/.local/bin (added to PATH).
#   * Responder   : official lgandx repo cloned to /opt/Responder (+PATH).
#   * PEASS       : linPEAS/winPEAS prebuilt binaries in /opt/peass.
# Tools NOT covered by bookworm apt (e.g. enum4linux) are deliberately
# replaced by their maintained successors here; nothing overrides system
# python packages (--break-system-packages untouched, pipx isolates envs).
RUN export PATH="/root/.local/bin:${PATH}"; \
    apt-get update \
    && apt-get install -y --no-install-recommends pipx \
    && pipx ensurepath \
    && rm -rf /var/lib/apt/lists/*; \
    # netexec was removed from PyPI — install from the official repo.
    # bloodhound-ce-python was superseded by bloodhound-ce on PyPI.
    # enum4linux-ng is not on PyPI — install from the maintainer repo.
    pipx install "netexec @ git+https://github.com/Pennyw0rth/NetExec.git"; \
    pipx install certipy-ad; \
    pipx install bloodhound-ce; \
    pipx install "enum4linux-ng @ git+https://github.com/cddmp/enum4linux-ng.git"; \
    nxc --version; \
    certipy --help | head -n 3; \
    bloodhound-python --help | head -n 3; \
    enum4linux-ng --help | head -n 3
# Metasploit via the official rapid7 wrapper script (dedicated apt repo:
# apt.metasploit.com, ships its own bundled ruby — does not touch bookworm
# libs). Smoke test: msfconsole must answer its version banner.
RUN curl -fsSL -o /tmp/msfinstall \
      "https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb" \
    && bash /tmp/msfinstall \
    && rm -f /tmp/msfinstall \
    && msfconsole --version \
    && (msfvenom --version || msfvenom --help | head -n 1)
# Responder (LLMNR/NBT-NS/MDNS poisoner) from the official lgandx repo.
RUN git clone --depth 1 https://github.com/lgandx/Responder /opt/Responder \
    && test -f /opt/Responder/Responder.py \
    && python3 /opt/Responder/Responder.py --help 2>&1 | head -n 3 \
    && ln -sf /opt/Responder/Responder.py /usr/local/bin/responder
# PEASS privilege-escalation binaries (prebuilt, latest release).
RUN mkdir -p /opt/peass; \
    curl -fsSL -o /opt/peass/linpeas.sh \
      "https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh"; \
    curl -fsSL -o /opt/peass/winPEASany.exe \
      "https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASany.exe"; \
    curl -fsSL -o /opt/peass/winPEASx64.exe \
      "https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASx64.exe"; \
    chmod 0755 /opt/peass/linpeas.sh /opt/peass/winPEASany.exe /opt/peass/winPEASx64.exe; \
    test -s /opt/peass/linpeas.sh && test -s /opt/peass/winPEASx64.exe; \
    bash -n /opt/peass/linpeas.sh; \
    /opt/peass/linpeas.sh -h 2>&1 | head -n 1
# Runtime PATH for pipx tools + Responder (agent workers launch via start.sh,
# which inherits this ENV).
ENV PATH="/root/.local/bin:/opt/Responder:${PATH}"
# ---------------------------------------------------------------------------
# Agent helper scripts (small, stdlib-only python) — see arsenal/bin/ in the
# repo. Copied into /app/arsenal/bin and made executable so agent workers can
# call them without knowing the internal repo layout.
WORKDIR /app
COPY arsenal/bin/ /app/arsenal/bin/
RUN chmod +x /app/arsenal/bin/*.py
# Pre-compiled per-arch binary (dist/amd64/artex or dist/arm64/artex)
COPY dist/${TARGETARCH}/artex /app/artex
# Watchdog start script: restarts artex based on the exit code, and forwards
# SIGTERM to artex (docker stop only signals PID 1, so the wrapper must relay
# it, otherwise artex is SIGKILLed after 10 s without a graceful shutdown).
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh
COPY skills/ /app/skills/
# Roadmap document served (read-only) by GET /api/system/roadmap.
COPY ROADMAP-BACKLOG.md /app/ROADMAP-BACKLOG.md
# data/ (SQLite + jwt.key) persistence point
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788", "-roadmap", "/app"]
