# d3x API + CLI: Python 3.12, JRE 21, JADX and Apktool.
FROM python:3.12-slim-trixie AS base

ARG JADX_VERSION=1.5.1
ARG APKTOOL_VERSION=2.10.0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    D3X_HOME=/data \
    D3X_JADX_BIN=/opt/jadx/bin/jadx \
    D3X_APKTOOL_BIN=/usr/local/bin/apktool \
    JAVA_OPTS="-Xmx4g"

RUN apt-get update \
 && apt-get install -y --no-install-recommends openjdk-21-jre-headless curl unzip ca-certificates tini \
 && curl -fsSL -o /tmp/jadx.zip "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
 && unzip -q /tmp/jadx.zip -d /opt/jadx && chmod +x /opt/jadx/bin/jadx \
 && curl -fsSL -o /opt/apktool.jar "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" \
 && printf '#!/bin/sh\nexec java $JAVA_OPTS -jar /opt/apktool.jar "$@"\n' > /usr/local/bin/apktool && chmod +x /usr/local/bin/apktool \
 && apt-get purge -y unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* /tmp/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY d3x_core ./d3x_core
COPY api ./api
COPY cli ./cli
RUN pip install .

RUN useradd --create-home --uid 10001 d3x && mkdir -p /data && chown d3x:d3x /data
USER d3x
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD curl -fsS http://127.0.0.1:8000/api/v1/health || exit 1

ENTRYPOINT ["tini", "--"]
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
