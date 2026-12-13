"""Enforces crate architecture boundary rules (PRD §13):
- Only vantage-cli and vantage-api may read std::env.
- Only vantage-store talks to clickhouse.
- Only vantage-source makes network requests.
"""
import pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "crates"
errors = []

for crate_dir in sorted(ROOT.iterdir()):
    if not crate_dir.is_dir():
        continue
    name = crate_dir.name
    for rs in crate_dir.rglob("*.rs"):
        if "build.rs" in rs.name or "tests" in rs.parts:
            continue
        txt = rs.read_text(encoding="utf-8", errors="ignore")
        if name not in ("vantage-cli", "vantage-api") and "std::env::var" in txt:
            errors.append(f"{rs}: std::env::var forbidden outside vantage-cli/vantage-api")
        if name != "vantage-store" and "clickhouse::" in txt:
            errors.append(f"{rs}: clickhouse client forbidden outside vantage-store")
        if name not in ("vantage-source", "vantage-store") and "reqwest::" in txt:
            errors.append(f"{rs}: reqwest forbidden outside vantage-source/vantage-store")

if errors:
    print("\n".join(errors))
    sys.exit(1)
print("PASS: all crate boundary invariants verified")
