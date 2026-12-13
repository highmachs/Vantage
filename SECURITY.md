# Security Policy

## Supported Versions

Vantage `0.1.x` is currently supported with security patches for parser safety, storage integrity, and HTTP API boundaries.

## Architectural Security Boundaries

Vantage enforces compile-time and CI-checked crate isolation boundaries (`scripts/check_boundaries.py`):

- **Environment isolation**: Only `vantage-cli` and `vantage-api` read process environment variables.
- **Network isolation**: Only `vantage-source` and `vantage-store` perform outbound HTTP/RPC/database I/O.
- **Native parser memory safety**: Untrusted block/transaction RLP payloads cross into `cpp/decode` (`vdecode`) behind bounded `std::span` / length checks and are continuously validated under Clang AddressSanitizer + UndefinedBehaviorSanitizer (`scripts/run_cpp_sanitizers.sh`, 20,000 mutated tx + block inputs).
- **Content-addressed integrity**: Stored raw blocks, receipts, traces, and MPT state witnesses are BLAKE3-hashed, zstd-compressed, and atomically committed in `vantage-vault` before indexing.
- **API access control**: All `/v1/*` operational endpoints outside `/v1/healthz` require bearer-token authentication (`Authorization: Bearer ...`) via `vantage-api` and bind to loopback (`127.0.0.1`) by default.
- **No secret persistence**: Configuration and scripts load paths, RPC URLs, and credentials from `.env` / environment variables; private keys used in local Anvil research harnesses are public Foundry dev keys only.

## Reporting a Vulnerability

Please do not open public issues for unpatched vulnerabilities in the native RLP decoder, FFI bridge, or HTTP API authentication path. Report vulnerabilities privately via GitHub Security Advisories or direct maintainer contact with reproduction inputs and affected crate/commit metadata.
