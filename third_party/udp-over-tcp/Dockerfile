# third_party/udp-over-tcp/Dockerfile — reproducible build of Mullvad's tcp2udp/udp2tcp
# (Architecture B adapter). Pinned toolchain image, tag, commit and Cargo.lock hash; see MANIFEST.
# Used by build.sh: docker build → copy the two binaries out → remove the container.
FROM rust:1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578
ARG UOT_REPO=https://github.com/mullvad/udp-over-tcp
ARG UOT_TAG=v0.5.0
ARG UOT_COMMIT=8a85dea7df36b969aeeb4f11a92c6c0eeed04c7f
ARG UOT_CARGO_LOCK_SHA256=ff12a9c954abbd107e2ea35bc3dfc6544a9c67613b5b9bfa6e6498a3b838e14c
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN git clone -q --depth 1 --branch "$UOT_TAG" "$UOT_REPO" /src \
 && cd /src \
 && test "$(git rev-parse HEAD)" = "$UOT_COMMIT" \
 && test "$(sha256sum Cargo.lock | cut -d' ' -f1)" = "$UOT_CARGO_LOCK_SHA256"
WORKDIR /src
# only the features the binaries need (no statsd/cadence)
RUN cargo build --release --locked --bins --features clap,env_logger \
 && sha256sum target/release/tcp2udp target/release/udp2tcp
