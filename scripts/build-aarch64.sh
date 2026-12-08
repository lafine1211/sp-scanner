#!/bin/sh
# 実機(Cardputer ZERO、Raspberry Pi Zero など。aarch64、Debian)向けにビルドする。
# Apple シリコンの Mac では arm64 のコンテナがそのまま動く。成果物は target/aarch64/release/。
set -eu
cd "$(dirname "$0")/.."
docker run --rm --platform linux/arm64 \
    -v "$PWD:/work" -w /work \
    -e CARGO_TARGET_DIR=/work/target/aarch64 \
    -v droid-check-cargo:/usr/local/cargo/registry \
    rust:1-bookworm \
    sh -c 'cargo test -q --workspace && cargo build -q --release --workspace'
ls -la target/aarch64/release/droid-check target/aarch64/release/droid-check-ui
