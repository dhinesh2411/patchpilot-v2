FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATCHPILOT_DATA_DIR=/data

RUN useradd --uid 1000 --create-home appuser \
    && mkdir -p /data && chown -R appuser:appuser /data
USER appuser

EXPOSE 8002

HEALTHCHECK --interval=10s --timeout=4s --start-period=8s --retries=6 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8002/api/health', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8002"]
