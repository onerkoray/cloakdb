# ARGs used in FROM must be declared before the first FROM.
ARG PG_MAJOR=17

FROM rust:1-bookworm AS build
WORKDIR /code
COPY Cargo.toml Cargo.lock ./
COPY .cargo ./.cargo
COPY crates ./crates
COPY postgres ./postgres
COPY web ./web
COPY ui/kit.css ui/theme.js ui/favicon.svg ui/i18n.js ./ui/
COPY ui/fonts ./ui/fonts
COPY examples/tedarik ./examples/tedarik
COPY examples/plugins ./examples/plugins
RUN cargo build --locked --release -p cloak-cli

FROM postgres:${PG_MAJOR}-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /data && chown postgres:postgres /data
WORKDIR /demo
COPY --from=build /code/target/release/cloak /usr/local/bin/cloak
COPY postgres/catalog.sql ./postgres/
COPY examples/tedarik ./examples/tedarik
COPY examples/plugins ./examples/plugins
USER postgres
ENTRYPOINT ["bash", "./examples/tedarik/e2e.sh"]
