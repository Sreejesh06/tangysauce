# Stage 1: Build the compiled React Governance Studio SPA
FROM node:22-alpine AS ui-builder

WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
RUN npx vite build --outDir /out/static --emptyOutDir

# Stage 2: Runtime Read-Only Azure Connector API + Bundled UI
FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AISPM_DATA_DIR=/tmp/aispm-data \
    AISPM_SELF_APP_NAME=ca-aispm-studio

COPY connector/requirements.txt /app/connector/requirements.txt
RUN pip install --no-cache-dir -r /app/connector/requirements.txt

COPY connector/ /app/connector/
COPY --from=ui-builder /out/static /app/connector/static/
COPY workloads/run_testcases.py /app/workloads/run_testcases.py

EXPOSE 8000

CMD ["sh", "-c", "python /app/connector/cli.py serve --host 0.0.0.0 --port ${PORT:-8000}"]
