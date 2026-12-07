FROM python:3.13-slim
WORKDIR /srv

# testssl.sh runtime needs: bash (present), the openssl CLI, a DNS client
# (dig) and hexdump (bsdextrautils) — all absent from python-slim.
# git only for the clone.
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssl dnsutils bsdextrautils ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

# testssl.sh ships as an external tool (GPL: runs as a separate process,
# never vendored into permesso's code — the project license rule).
RUN git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl.sh \
    && ln -s /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh \
    && testssl.sh --version >/dev/null

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ app/
ENV PORT=8322 DATA_DIR=/data
VOLUME /data
EXPOSE 8322
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8322\")}/healthz', timeout=3)"]
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8322}"]
