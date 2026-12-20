FROM rust:1-slim-bookworm AS builder

WORKDIR /usr/src/ext-proc-rs

# Cache dependencies first
COPY Cargo.toml ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs \
    && cargo build --release \
    && rm -rf src

# Build and unit-test the real binary
COPY src ./src
RUN touch src/main.rs && cargo test && cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/src/ext-proc-rs/target/release/ggateway-ext-proc /usr/local/bin/ggateway-ext-proc

EXPOSE 50051
ENTRYPOINT ["/usr/local/bin/ggateway-ext-proc"]
