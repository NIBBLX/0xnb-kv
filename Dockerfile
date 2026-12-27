FROM debian:bookworm-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends g++ make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY include/ include/
COPY src/ src/
COPY Makefile .
RUN make ARCH_FLAGS="-march=x86-64-v2" build/oxnb_kv_server build/liboxnb_kv.so

FROM debian:bookworm-slim
RUN useradd -r -s /usr/sbin/nologin oxnb && mkdir -p /data && chown oxnb:oxnb /data
COPY --from=builder /src/build/oxnb_kv_server /usr/local/bin/oxnb_kv_server
COPY --from=builder /src/build/liboxnb_kv.so /usr/local/lib/liboxnb_kv.so
RUN ldconfig
USER oxnb
EXPOSE 6379
VOLUME ["/data"]
ENTRYPOINT ["oxnb_kv_server", "--host", "0.0.0.0", "--port", "6379", "--data-dir", "/data", "--wal"]
