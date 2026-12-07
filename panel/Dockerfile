FROM python:3.13-slim
WORKDIR /srv

# testssl.sh runtime needs (its self-check fails at the FIRST missing
# one, so cover the whole list): bash (present), openssl CLI, dig,
# hexdump (bsdextrautils), ps (procps), awk (mawk) — none shipped by
# python-slim. git only for the clone.
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssl dnsutils bsdextrautils procps mawk ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

# testssl.sh ships as an external tool (GPL: runs as a separate process,
# never vendored into permesso's code — the project license rule).
RUN git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl.sh \
    && ln -s /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh \
    && testssl.sh --version >/dev/null

# nuclei (MIT) — pinned release; templates fetched ONCE here, at BUILD
# time: the disclosed setup step, never inside a scan window (the scan
# worker only symlinks this directory into each scan's throwaway HOME)
ARG NUCLEI_VERSION=3.11.1
RUN python3 -c "import urllib.request; urllib.request.urlretrieve(\
      'https://github.com/projectdiscovery/nuclei/releases/download/\
v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip', '/tmp/nuclei.zip')" \
    && python3 -c "import zipfile; \
zipfile.ZipFile('/tmp/nuclei.zip').extract('nuclei', '/usr/local/bin')" \
    && chmod +x /usr/local/bin/nuclei && nuclei -version
RUN mkdir -p /opt/nuclei && HOME=/opt/nuclei nuclei -update-templates \
    && test -d /opt/nuclei/nuclei-templates
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei/nuclei-templates

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ app/
ENV PORT=8322 DATA_DIR=/data
VOLUME /data
EXPOSE 8322
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8322\")}/healthz', timeout=3)"]
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8322}"]
