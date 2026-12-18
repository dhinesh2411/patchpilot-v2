FROM python:3.13-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir --requirement requirements.txt && python -m pip uninstall -y pip && rm -rf /usr/local/lib/python3.13/ensurepip && apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* && mkdir /data && chown 1000:1000 /data
COPY app ./app
ENV SOC_DB=/data/investigations.db PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 1000:1000
EXPOSE 8000
HEALTHCHECK --interval=20s --timeout=4s CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/api/health',timeout=2)"
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000","--no-access-log"]
