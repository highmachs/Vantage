set shell := ["pwsh", "-NoLogo", "-Command"]

init:
    docker compose up -d clickhouse
    cargo run --bin vantage -- init

doctor:
    cargo run --bin vantage -- doctor

build:
    cargo build --workspace

test:
    cargo test --workspace

bench suite="decode":
    cargo run --release --bin vantage -- bench run --suite {{suite}}

lint:
    cargo fmt --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo deny check licenses
    python scripts/check_boundaries.py
