# Glashaus: one container, one process (NiceGUI UI + REST API), SQLite in /data.
FROM python:3.13-slim

RUN pip install --no-cache-dir "uv>=0.11,<0.12"

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    GLASHAUS_DATABASE_URL=sqlite:////data/glashaus.db \
    GLASHAUS_BACKUP_DIR=/data/backups

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY glashaus ./glashaus
RUN uv sync --frozen --no-dev

RUN useradd --system --uid 10001 --home /data glashaus \
    && mkdir -p /data && chown glashaus /data
USER glashaus
VOLUME /data
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')"

CMD ["glashaus"]
