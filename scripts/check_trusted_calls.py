#!/usr/bin/env python3
"""Check that the constructors that widen trust are called only where audited.

Clippy's `disallowed-methods` lint, configured in `clippy.toml`, bans these
constructors, and the workspace lints make the ban an error. Code can still silence
the lint locally. This check fails if:

- `clippy.toml` no longer bans one of the constructors,
- a crate does not use the workspace lints, or
- the lint is allowed or expected anywhere but in the audited conversion points and
  in test code.

Test code is an integration test below a `tests` directory or a module declared right
after `#[cfg(test)]`, which Rust code here keeps at the end of a source file.
"""

import re
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]

BANNED = (
    "rugix_bundle_core::TrustConfig::from_device_configuration",
    "rugix_bundle_core::Overrides::trust_header_hash",
    "rugix_bundle_core::Overrides::replace_roots",
    "rugix_bundle_core::Overrides::skip_verification",
)

# Audited conversion points, which may call the banned constructors.
AUDITED = (
    "crates/apps/rugix-ctrl/src/trust.rs",
    "crates/apps/rugix-ctrl/src/operations/install/overrides.rs",
)

EXCEPTION = re.compile(r"(allow|expect)\s*\([^)]*disallowed_methods")
TEST_MODULE = re.compile(r"^(pub(\(crate\))? )?mod \w+")


def find_problems(project: Path) -> list[str]:
    """Return a description of every violation in `project`."""
    problems = []
    clippy = (project / "clippy.toml").read_text()
    for path in BANNED:
        if f'"{path}"' not in clippy:
            problems.append(f"clippy.toml does not ban {path}")
    for manifest in sorted(project.glob("crates/*/*/Cargo.toml")):
        if not re.search(r"^\[lints\]\s*\nworkspace\s*=\s*true", manifest.read_text(), re.M):
            problems.append(f"{manifest.relative_to(project)} does not use the workspace lints")
    for source in sorted(project.glob("crates/**/*.rs")):
        relative = source.relative_to(project).as_posix()
        if relative in AUDITED or "/tests/" in f"/{relative}":
            continue
        lines = source.read_text().splitlines()
        test_module = None
        for number, line in enumerate(lines, start=1):
            if (
                test_module is None
                and line.startswith("#[cfg(test)]")
                and number < len(lines)
                and TEST_MODULE.match(lines[number])
            ):
                test_module = number
            if EXCEPTION.search(line) and test_module is None:
                problems.append(f"{relative}:{number}: disallowed methods allowed outside audited code")
    return problems


def main() -> int:
    problems = find_problems(PROJECT)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
