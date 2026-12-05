#!/bin/sh
# Builds the browser lab into web/pkg. Then serve the web folder, for example with:
#   python3 -m http.server --directory web
set -e
cd "$(dirname "$0")/.."
version=$(grep -A1 'name = "wasm-bindgen"' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')
rustup target add wasm32-unknown-unknown
cargo install --quiet wasm-bindgen-cli --version "$version" --locked --root target/tools
cargo build --release --locked --target wasm32-unknown-unknown -p ropework-web
target/tools/bin/wasm-bindgen --target web --no-typescript --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/ropework_web.wasm
