# Base image ships Chromium matching playwright==1.64.1 (pinned in pyproject.toml).
# x86_64 only (docker-compose.yml pins platform: linux/amd64).
FROM mcr.microsoft.com/playwright/python:v1.64.1-noble

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    DATA_DIR=/data \
    TMPDIR=/data/tmp

WORKDIR /app
COPY pyproject.toml README.md ./
RUN mkdir -p src/nessus_report && touch src/nessus_report/__init__.py \
    && pip install --no-cache-dir . \
    && rm -rf src /app/build

COPY src ./src
RUN pip install --no-cache-dir --no-deps . && rm -rf /app/build

# Build metadata (declared late so changing them never busts the dependency layers above).
ARG APP_VERSION=dev
ARG GIT_SHA=dev
ARG BUILD_DATE=
ENV APP_VERSION=${APP_VERSION} \
    GIT_SHA=${GIT_SHA} \
    BUILD_DATE=${BUILD_DATE}
LABEL org.opencontainers.image.source="https://github.com/angganovryanputra/nessus-report" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}"

# /data is the only writable location. The entrypoint starts as root, hands /data to
# pwuser (uid 1001) when needed, then drops privileges: the app never runs as root.
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN id pwuser && chmod 0755 /usr/local/bin/entrypoint.sh \
    && mkdir -p /data/tmp && chown -R pwuser:pwuser /data
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/healthz >/dev/null || exit 1

CMD ["sh", "-c", "exec uvicorn nessus_report.web.app:app_factory --factory --host 0.0.0.0 --port 8080 --proxy-headers --forwarded-allow-ips=\"${FORWARDED_ALLOW_IPS:-127.0.0.1}\""]
