# 計測用の署名器（harness/signer.c）。ビルドのコンテキストは harness/。
FROM node:24-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libsecp256k1-dev
COPY signer.c /src/signer.c
RUN gcc -O2 -o /signer /src/signer.c -lsecp256k1

FROM node:24-slim
RUN apt-get update && apt-get install -y --no-install-recommends libsecp256k1-1 && rm -rf /var/lib/apt/lists/*
COPY --from=build /signer /usr/local/bin/signer
ENTRYPOINT ["/usr/local/bin/signer"]
