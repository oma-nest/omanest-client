# syntax=docker/dockerfile:1
FROM rust:1.100.1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked

FROM python:3.13-slim-bookworm
RUN groupadd -g 1001 fiction-a && useradd -u 1001 -g 1001 fiction-a \
 && groupadd -g 1002 fiction-b && useradd -u 1002 -g 1002 fiction-b \
 && groupadd -g 1003 relay && useradd -u 1003 -g 1003 relay \
 && mkdir -m 755 /state \
 && install -d -m 700 -o 1001 -g 1001 /state/1001 \
 && install -d -m 700 -o 1002 -g 1002 /state/1002 \
 && install -d -m 700 -o 1003 -g 1003 /state/1003 \
 && install -d -m 700 /state/0
COPY --from=build /src/target/release/omanest /usr/local/bin/omanest
COPY tests/account-preview/relay.py tests/account-preview/helper.py /harness/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 1003:1003
ENTRYPOINT ["python3", "/harness/relay.py"]
