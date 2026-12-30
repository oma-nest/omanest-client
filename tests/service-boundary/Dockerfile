FROM rust:1.100.1-bookworm AS build
RUN rustup component add clippy rustfmt
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN useradd -m -u 1001 fixture-build && chown -R 1001:1001 /src /usr/local/cargo
USER 1001:1001
RUN cargo test --workspace --locked
USER 0:0
RUN cargo test --locked -p omanest-input-verifier service -- --ignored --nocapture
RUN cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings
RUN cargo build --release --locked -p omanest-boundary-probe -p omanest-input-verifier

FROM python:3.13-slim-bookworm
RUN groupadd -g 2400 probe && groupadd -g 1001 fiction-a && groupadd -g 1002 fiction-b \
 && useradd -u 1001 -g 2400 fiction-a && useradd -u 1002 -g 2400 fiction-b \
 && mkdir -m 700 /state && install -d -m 2750 -g 2400 /probe
RUN sed -i -E 's/^(passwd|group):.*/\1: files/' /etc/nsswitch.conf
COPY --from=build /src/target/release/omanest-boundary-probe /usr/local/bin/omanest-boundary-probe
COPY tests/service-boundary/helper.py /harness/helper.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
CMD ["omanest-boundary-probe", "serve", "--test-only"]
