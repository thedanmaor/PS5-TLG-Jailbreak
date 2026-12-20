FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iproute2 openssl procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app

# Inside the container listen on unprivileged ports; scripts/docker_run.py maps
# host UDP 53 -> 5353, TCP 443 -> 8443 and TCP 8444 -> 8444.
ENV PYTHONUNBUFFERED=1 \
    PS5_HOST_PORT=8443 \
    PS5_DNS_PORT=5353 \
    PS5_KPORT=8444

ENTRYPOINT ["python3", "-u", "/app/run_1410_hen.py"]
