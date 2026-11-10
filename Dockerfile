# Base image ships Chromium matching playwright==1.64.1 (pinned in pyproject.toml).
FROM --platform=linux/amd64 mcr.microsoft.com/playwright/python:v1.64.1-noble

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    DATA_DIR=/data \
    TMPDIR=/data/tmp

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install . && rm -rf /app/build

# /data is the only writable location; the bind mount must be owned by uid 1001.
RUN id pwuser && mkdir -p /data/tmp && chown -R pwuser:pwuser /data
USER pwuser

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=4).status==200 else 1)"

CMD ["uvicorn", "nessus_report.web.app:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8080"]
