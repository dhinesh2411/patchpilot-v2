FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv/agent
COPY ai-agents/requirements.txt ./
RUN pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.txt && \
    python -m pip uninstall -y pip && \
    rm -rf /usr/local/lib/python3.13/ensurepip && \
    apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
COPY ai-agents/analyst.py ai-agents/service.py ai-agents/registry.py ./
USER 65532:65532
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=4s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/health', timeout=2).close()"
CMD ["gunicorn", "--bind=0.0.0.0:8081", "--workers=2", "--threads=2", "--timeout=60", "--graceful-timeout=30", "--worker-tmp-dir=/tmp", "service:app"]
