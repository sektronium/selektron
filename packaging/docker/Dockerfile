# syntax=docker/dockerfile:1
# Build a partir da RAIZ do repo (contexto = raiz, não packaging/):
#   docker build -f packaging/docker/Dockerfile -t selektron:0.1.1 .
# O .dockerignore precisa estar na raiz do contexto para valer:
#   cp packaging/docker/.dockerignore .dockerignore   (antes do build)
# NÃO EXECUTADO nesta VM: docker/podman/buildah ausentes (ver ../README.md).
# Alternativa sem compilar: baixar o asset musl da release, conferir o
# SHA256SUMS.txt e usar FROM scratch + COPY do binário — mesmo estágio final.

FROM rust:alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Só o binário de produto; selektron-mock-server é fixture e fica fora.
RUN cargo build --release --locked -p selektron-cli --bin selektron \
 && cp target/release/selektron /selektron

FROM scratch
COPY --from=build /selektron /usr/local/bin/selektron
# Sem shell, sem libc, sem usuário nomeado: uid numérico não-root.
# audit/intake escrevem em --out: monte um volume gravável nesse caminho.
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/selektron"]
CMD ["--help"]
