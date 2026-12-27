# strfry のイメージ（node が無いもの。版も、もとの OS も問わない）に、node だけを足す。strfry とその
# ライブラリは変わらない。node が要るライブラリは node のイメージのものを /opt/node に置き、node だけが
# それを使う（古い Alpine の libstdc++ では動かないため）。
#
#   docker build -t <新しい名前> --build-arg BASE=<strfry のイメージ> - < scripts/add-node.Dockerfile
ARG BASE
FROM node:24-alpine AS node
RUN mkdir -p /opt/node/lib && cp /usr/local/bin/node /opt/node/ \
  && cp -L /lib/ld-musl-*.so.1 /usr/lib/libstdc++.so.6 /usr/lib/libgcc_s.so.1 /opt/node/lib/ \
  && mv /opt/node/lib/ld-musl-*.so.1 /opt/node/lib/ld-musl.so.1 \
  && printf '#!/bin/sh\nexec /opt/node/lib/ld-musl.so.1 --library-path /opt/node/lib /opt/node/node "$@"\n' > /opt/node/run \
  && chmod 755 /opt/node/run

FROM ${BASE}
COPY --from=node /opt/node /opt/node
# 入口の 1 行目（#!/usr/local/bin/node）から見える場所。最後に、両方がこのイメージで動くことを確かめる
RUN mkdir -p /usr/local/bin && ln -s /opt/node/run /usr/local/bin/node \
  && node -e 'URL.parse("wss://relay.example.com/")' && /app/strfry --version
