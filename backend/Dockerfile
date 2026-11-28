FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    AEGIS_DATABASE_PATH=/data/aegis.db \
    FASTEMBED_CACHE_PATH=/data/fastembed_cache \
    HF_HOME=/data/huggingface

# Unprivileged user; /data is where the SQLite file lives (mount a volume here to keep it).
RUN useradd --system --uid 10001 --no-create-home aegis \
    && mkdir /data && chown aegis /data

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app ./app
COPY knowledge ./knowledge

USER aegis
VOLUME /data
EXPOSE 8000

# Healthy once the API answers (urlopen raises on any non-2xx, giving a non-zero exit).
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"]

# One worker only: the graph is held in memory and SQLite has a single writer (see README, Limitations).
# --no-access-log: the app already writes one structured JSON log line per request.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]