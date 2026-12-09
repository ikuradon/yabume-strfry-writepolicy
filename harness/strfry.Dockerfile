# 計測用の strfry（fork の ikuradon/privileged-readers）。write policy（node）を同じコンテナで動かすため node:24-slim の上に作る。
# ビルドのコンテキストは harness/.work/strfry-src（scripts/prepare-strfry.sh が書き出す）。
FROM node:24-slim AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    g++ make pkg-config libtool ca-certificates perl \
    libssl-dev zlib1g-dev liblmdb-dev libflatbuffers-dev \
    libsecp256k1-dev libzstd-dev libb2-dev

WORKDIR /build
COPY . .
RUN make -j16

FROM node:24-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    liblmdb0 libsecp256k1-1 libzstd1 libflatbuffers2 libb2-1 libssl3 zlib1g \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /build/strfry /app/strfry
WORKDIR /app
ENTRYPOINT ["/app/strfry"]
CMD ["relay"]
