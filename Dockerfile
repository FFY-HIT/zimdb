FROM golang:1.26.8-trixie AS go-toolchain
FROM debian:trixie-slim

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential ca-certificates git make pkg-config \
    python3 python3-pip python3-venv golang-go \
    libldns-dev liblz4-dev libzstd-dev libssl-dev librocksdb-dev \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/venv
COPY --from=go-toolchain /usr/local/go /usr/local/go
ENV PATH="/opt/venv/bin:/usr/local/go/bin:${PATH}"
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY requirements-test.txt /src/requirements-test.txt
RUN python3 -m pip install --no-cache-dir -r requirements-test.txt
COPY . /src
RUN make -j2 && make check

# Third-party source is fetched into the build image, not vendored in this repo.
ARG DNSROCKS_COMMIT=4398be9512711203b8d83f8d79af578f2c46eb3f
RUN git init /opt/facebook-dns \
    && git -C /opt/facebook-dns remote add origin https://github.com/facebook/dns.git \
    && git -C /opt/facebook-dns fetch --depth 1 origin "$DNSROCKS_COMMIT" \
    && git -C /opt/facebook-dns checkout --detach FETCH_HEAD
RUN python3 reproduction/build_tools.py all --out /opt/experiment-tools \
    --dnsrocks-source /opt/facebook-dns/dnsrocks
CMD ["make", "check"]
