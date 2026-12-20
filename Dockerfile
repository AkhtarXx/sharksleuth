FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Use Wireshark's official stable PPA so the image gets a current tshark (4.6.x) rather than
# the older distro package; for hostile captures still prefer a pinned 5.0.1/4.6.11 install.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv ca-certificates software-properties-common gnupg \
    && add-apt-repository -y ppa:wireshark-dev/stable \
    && apt-get update \
    && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin sharksleuth

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY examples ./examples

RUN python3 -m pip install --break-system-packages --no-cache-dir . \
    && rm -rf /root/.cache

USER sharksleuth
ENTRYPOINT ["sharksleuth"]
CMD ["--help"]
