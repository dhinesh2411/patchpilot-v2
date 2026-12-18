FROM python:3.13-slim
RUN python -m pip uninstall -y pip && rm -rf /usr/local/lib/python3.13/ensurepip && apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
WORKDIR /srv
COPY notifications.py jira.py email_route.py ./
USER 1000:1000
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
HEALTHCHECK --interval=20s --timeout=3s CMD python -c "import os,time; assert time.time()-os.stat('/tmp/soc-notifier-heartbeat').st_mtime < 60"
CMD ["python","notifications.py"]

