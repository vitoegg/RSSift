FROM rust:1-alpine AS builder

ARG TARGETARCH
ARG TARGETVARIANT

RUN apk add --no-cache build-base

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src

ENV RUSTFLAGS="-C target-feature=+crt-static"
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,id=target-${TARGETARCH}${TARGETVARIANT},target=/src/target \
    TARGET="$(rustc -vV | sed -n 's/^host: //p')" && \
    cargo build --release --locked --target "$TARGET" && \
    cp "/src/target/$TARGET/release/rssift" /rssift

FROM scratch AS runtime
ENV DATA_DIR=/app/data
VOLUME ["/app/data"]
ENTRYPOINT ["/rssift"]

FROM runtime AS prebuilt
ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/rssift /rssift

FROM runtime
COPY --from=builder /rssift /rssift
