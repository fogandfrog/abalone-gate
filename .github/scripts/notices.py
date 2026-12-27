"""Read Cargo metadata on stdin and collect licenses from the locked dependencies."""
import json
import sys
from pathlib import Path

packages = sorted(
    (p for p in json.load(sys.stdin)["packages"] if p["source"]),
    key=lambda p: (p["name"], p["version"]),
)
if not packages:
    sys.exit("Expected Cargo metadata with dependencies")
texts = {}
print("Abalone Gate | Third-party notices for the Rust workspace")
print("Includes development and target-specific packages. Each retains its own terms.")
print("The final section groups identical texts by package and source file.")
for package in packages:
    name = package["name"] + " " + package["version"]
    root = Path(package["manifest_path"]).parent
    print(f'{name}  {package["license"] or package["license_file"]}')
    paths = sorted(
        p for p in root.rglob("*")
        if p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT"))
        and p.suffix.lower() not in {".rs", ".c", ".h", ".py", ".sh"}
        and p.is_file() and not p.is_symlink()
    )
    if not paths:
        # These crates declare Apache-2.0 as an option but omit a standalone text.
        if package["name"] not in {
            "asn1-rs-impl", "opentelemetry", "opentelemetry-http",
            "opentelemetry-otlp", "opentelemetry_sdk", "r-efi",
        } or package["license"] not in {
            "MIT/Apache-2.0", "Apache-2.0", "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
        }:
            sys.exit(f"Missing license for {name}")
        texts.setdefault(Path("LICENSE-APACHE").read_text().strip(), []).append(
            f"{name} / Apache-2.0 (workspace copy)"
        )
    for path in paths:
        path.resolve().relative_to(root.resolve())
        text = path.read_text(encoding="utf-8").strip()
        if text:
            texts.setdefault(text, []).append(f"{name} / {path.relative_to(root)}")
for text, files in texts.items():
    print("\n" + "=" * 72)
    print(*files, sep="\n")
    print()
    print("\n".join(line.rstrip() for line in text.splitlines()))
