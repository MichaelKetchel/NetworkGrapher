# Stage 1: Build Vue 3 + TypeScript frontend bundle
FROM node:22-alpine AS frontend-builder

WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build


# Stage 2: Minimal Python 3.14 runtime (strictly read-only by default)
FROM python:3.14-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NG_READ_ONLY=true \
    NG_SITES_DIR=/app/sites \
    NG_DATA_DIR=/app/data \
    NG_FRONTEND_DIST_DIR=/app/frontend/dist

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin networkgrapher

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY sites/demo.yaml ./sites/demo.yaml
COPY --from=frontend-builder /build/frontend/dist ./frontend/dist

RUN pip install --no-cache-dir . \
    && mkdir -p /app/data /app/sites \
    && chown -R networkgrapher:networkgrapher /app

USER networkgrapher
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/health || exit 1

CMD ["uvicorn", "networkgrapher.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
