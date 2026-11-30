ARG BASE_IMAGE=docker.io/library/debian:bookworm-slim
FROM ${BASE_IMAGE}

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl python3 tshark \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY route_discovery.py /app/route_discovery.py
RUN chmod 0755 /app && chmod 0444 /app/route_discovery.py
USER 65534:65534
ENTRYPOINT ["python3", "/app/route_discovery.py"]
