# Build a static musl binary so the runtime image does not need Debian's
# glibc, perl-base, PAM, or other OS packages.
FROM rust:1.97.0-bookworm@sha256:8fa55b2f3ddf97471ab6a767bfa3f37e6bad0986ba823e75fea57e2a2a5c3073 AS builder
WORKDIR /src

ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && arch="${TARGETARCH:-}" \
    && if [ -z "$arch" ]; then \
         case "$(uname -m)" in \
           x86_64) arch=amd64 ;; \
           aarch64) arch=arm64 ;; \
           *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
         esac; \
       fi \
    && case "$arch" in \
         amd64) rust_target=x86_64-unknown-linux-musl ;; \
         arm64) rust_target=aarch64-unknown-linux-musl ;; \
         *) echo "unsupported TARGETARCH=$arch" >&2; exit 1 ;; \
       esac \
    && rustup target add "$rust_target" \
    && printf '%s\n' "$rust_target" > /tmp/rust_target

COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN rust_target="$(cat /tmp/rust_target)" \
    && cargo build --release --locked --target "$rust_target" \
    && cp "target/${rust_target}/release/safexip" /safexip \
    && chmod 0755 /safexip \
    && setcap cap_net_bind_service=+ep /safexip
# File capabilities must survive COPY; BuildKit preserves them, the legacy builder does not.

FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2

COPY --from=builder /safexip /usr/bin/safexip
COPY LICENSE-APACHE LICENSE-MIT /usr/share/licenses/safexip/

EXPOSE 53/udp 53/tcp 8080/tcp
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.source="https://github.com/ineentho/safexip"
# Numeric UID matches production Compose (`user: "10001:10001"`).
USER 10001
ENTRYPOINT ["/usr/bin/safexip"]
