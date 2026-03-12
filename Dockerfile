# ============================================================
# Multi-stage Dockerfile para AWS Security Intelligence Pipeline
# ============================================================
FROM python:3.12-slim AS base

# Evitar prompts interactivos y configurar Python
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Instalar dependencias del sistema
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*

# Copiar e instalar dependencias de Python
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar código fuente
COPY app/ ./app/
COPY worker/ ./worker/
COPY callback_server.py .

# Crear usuario no-root por seguridad
RUN useradd --create-home appuser
USER appuser

# ============================================================
# Target: API (FastAPI Ingestion Service)
# ============================================================
FROM base AS api
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# ============================================================
# Target: Worker (SQS Consumer)
# ============================================================
FROM base AS worker
CMD ["python", "-m", "worker.processor"]

# ============================================================
# Target: Callback Server (SIEM Mock)
# ============================================================
FROM base AS callback
EXPOSE 8001
CMD ["uvicorn", "callback_server:app", "--host", "0.0.0.0", "--port", "8001"]
