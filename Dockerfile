FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    WG_STATE_DIR=/var/lib/wg-manager \
    WG_DB_PATH=/var/lib/wg-manager/wg-manager.sqlite3

RUN apt-get update \
    && apt-get install -y --no-install-recommends wireguard-tools iproute2 ca-certificates libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY config.py main.py ./
COPY bot ./bot
COPY db ./db
COPY scheduler ./scheduler
COPY wg ./wg

RUN pip install --no-cache-dir .

RUN groupadd --system --gid 10001 wgmanager \
    && useradd --system --uid 10001 --gid wgmanager --home-dir /app --shell /usr/sbin/nologin wgmanager \
    && mkdir -p /var/lib/wg-manager \
    && setcap cap_net_admin+ep /usr/bin/wg \
    && chown -R wgmanager:wgmanager /app /var/lib/wg-manager

USER wgmanager:wgmanager

VOLUME ["/var/lib/wg-manager"]

HEALTHCHECK --interval=60s --timeout=10s --start-period=20s --retries=3 \
  CMD ["python", "main.py", "--check"]

ENTRYPOINT ["python", "main.py"]
