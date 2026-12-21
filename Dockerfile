FROM python:3.13-slim-bookworm AS build
WORKDIR /build
COPY pyproject.toml ./
COPY vpn_guard ./vpn_guard
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.13-slim-bookworm
LABEL org.opencontainers.image.title="VPN Scanner Guard" \
      org.opencontainers.image.description="SSH controller for UFW network filters. Run template to print a sample project."
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --shell /usr/sbin/nologin guard \
    && install -d -m 0700 -o guard -g guard /config /data /home/guard/.ssh
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    pip install --no-cache-dir --no-index /wheels/*.whl
ENV VPN_GUARD_CONFIG_DIR=/config VPN_GUARD_STATE_DIR=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER guard
WORKDIR /home/guard
ENTRYPOINT ["vpn-scanner-guard"]
CMD ["serve"]
