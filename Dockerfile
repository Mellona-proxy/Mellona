# Stage 1: Build frontend (only runs on native platform, output is platform-independent)
FROM --platform=$BUILDPLATFORM node:22-slim AS frontend
RUN npm install -g npm@latest
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm exec tsc -- -b && npm exec vite -- build

# Stage 2: Prepare cargo chef recipe
FROM rust:slim-bookworm AS chef
RUN apt-get update && apt-get install -y cmake clang pkg-config libssl-dev perl && rm -rf /var/lib/apt/lists/*
RUN cargo install cargo-chef
WORKDIR /app

FROM chef AS planner
COPY crates/ ./crates/
COPY Cargo.toml Cargo.lock ./
RUN cargo chef prepare --recipe-path recipe.json

# Stage 3: Build backend
FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY crates/ ./crates/
COPY Cargo.toml Cargo.lock ./
RUN cargo build --release --bin mellona

# Stage 4: Runtime
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app

COPY --from=builder /app/target/release/mellona /app/mellona
COPY --from=frontend /app/frontend/dist/ /app/dist/

RUN mkdir -p /app/data /etc/certs/acme /etc/certs/user

VOLUME ["/etc/certs", "/app/data"]

EXPOSE 80 443 9000

CMD ["/app/mellona"]
