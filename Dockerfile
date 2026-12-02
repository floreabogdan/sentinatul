FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    SENTINEL_DB=/data/sentinel.db SENTINEL_INBOX=/data/inbox
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY sentinel ./sentinel
COPY probe/sentinel-probe.py ./probe/sentinel-probe.py
# release verifier + public key (committed; the build needs it)
COPY probe/relsig.py probe/release-key.json ./probe/
# signed releases (tools/probe_release.py sign, committed); imported into /data at startup and sync
COPY probe/releases/ ./probe/releases/
# the install bundle (GET /probe/install-<seq>.tar): installer, updater and units next to the signed release
COPY probe/install.sh probe/sentinel-probe-updater.py ./probe/
COPY probe/systemd/ ./probe/systemd/
RUN chmod -R a+rX,go-w /app

USER 1000:1000
EXPOSE 8090
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz')"
CMD ["python", "-m", "sentinel", "serve", "--host", "0.0.0.0", "--port", "8090"]
