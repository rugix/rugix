#!/usr/bin/env python3
"""Check that the constructors that widen trust are called only where audited.

Clippy's `disallowed-methods` lint, configured in `clippy.toml`, bans these
constructors, and the workspace lints make the ban an error. Code can still silence
the lint locally, directly or through a lint group. This check fails if:

- `clippy.toml` no longer bans one of the constructors,
- the workspace lints no longer deny `disallowed_methods`,
- a crate does not use the workspace lints,
- an attribute allows or expects the lint, or a group containing it, anywhere but in
  the audited conversion points and in test code,
- an audited conversion point silences the lint other than with
  `#[expect(clippy::disallowed_methods, reason = "...")]`,
- Rugix Ctrl opens bundles for inspection outside its inspection module, or
- `rugix-pki` or `rugix-bundle-core` read the clock, which their callers pass in.

Test code is an integration test below a `tests` directory or the body of a module
declared right after `#[cfg(test)]` that ends the source file.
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
    "rugix_admission::AdmissionPolicy::from_device_configuration",
    "rugix_admission::AdmissionOverride::skip_compatibility_check",
    "rugix_admission::VersionOverride::allow_downgrade",
    "rugix_admission::Installed::loaded",
    "rugix_admission::AppFloor::loaded",
    "rugix_admission::GenerationComponents::loaded",
    "rugix_admission::Locked::loaded",
    "rugix_authorization::Authority::root_operator",
    "rugix_authorization::DaemonPolicy::from_daemon_configuration",
)

# Audited conversion points, which may call the banned constructors.
AUDITED = (
    "crates/libs/rugix-authorization/src/lib.rs",
    "crates/apps/rugix-ctrl/src/trust.rs",
    "crates/apps/rugix-ctrl/src/components/installed.rs",
    "crates/apps/rugix-ctrl/src/apps/manager/floors.rs",
    "crates/apps/rugix-ctrl/src/daemon/config.rs",
    "crates/apps/rugix-ctrl/src/cli/exec.rs",
    "crates/apps/rugix-ctrl/src/init/mod.rs",
)

# The only module of Rugix Ctrl that may open bundles for inspection.
CTRL_SOURCES = "crates/apps/rugix-ctrl/src/"
CTRL_INSPECTION = "crates/apps/rugix-ctrl/src/bundle/inspect.rs"

# Crates that never read the clock, outside comments and tests.
CLOCK_FREE = (
    "crates/libs/rugix-pki/src/",
    "crates/libs/rugix-bundle-core/src/",
)
CLOCK = re.compile(
    r"\b(SystemTime|Instant|Timestamp|Utc|Local|OffsetDateTime|Zoned)::now(_utc|_local)?\b"
)
COMMENT = re.compile(r"//[^\n]*")

# Lints whose exceptions silence `disallowed_methods`.
SILENCING = r"(clippy::)?disallowed_methods|clippy::(all|style)|warnings"
ATTRIBUTE = re.compile(r"#!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]", re.S)
EXCEPTION = re.compile(rf"\b(allow|expect)\s*\((?:[^()]|\([^()]*\))*\b({SILENCING})\b", re.S)
AUDITED_EXCEPTION = re.compile(
    r'#\[expect\(\s*clippy::disallowed_methods\s*,\s*reason\s*=\s*"[^"]*"\s*,?\s*\)\]'
)
TEST_MODULE = re.compile(r"#\[cfg\(test\)\]\s*\n(pub(\(crate\))? )?mod \w+\s*\{")
INSPECTION = re.compile(
    r"\.inspect\(\)|\b(BundleReader|ParsedBundle)::inspect\b|\bInspectionReader\b|\bInspectedBundle\b"
)


def find_problems(project: Path) -> list[str]:
    """Return a description of every violation in `project`."""
    problems = []
    clippy = (project / "clippy.toml").read_text()
    for path in BANNED:
        if f'"{path}"' not in clippy:
            problems.append(f"clippy.toml does not ban {path}")
    workspace = (project / "Cargo.toml").read_text()
    if not re.search(r'^disallowed_methods\s*=\s*"deny"', workspace, re.M):
        problems.append("Cargo.toml does not deny disallowed_methods")
    for manifest in sorted(project.glob("crates/*/*/Cargo.toml")):
        if not re.search(r"^\[lints\]\s*\nworkspace\s*=\s*true", manifest.read_text(), re.M):
            problems.append(f"{manifest.relative_to(project)} does not use the workspace lints")
    for source in sorted(project.glob("crates/**/*.rs")):
        relative = source.relative_to(project).as_posix()
        if "/tests/" in f"/{relative}":
            continue
        text = source.read_text()
        production = production_end(text)

        def line(offset: int) -> int:
            return text.count("\n", 0, offset) + 1

        for attribute in ATTRIBUTE.finditer(text):
            if not EXCEPTION.search(attribute.group()):
                continue
            if relative in AUDITED:
                if not AUDITED_EXCEPTION.fullmatch(attribute.group()):
                    problems.append(
                        f"{relative}:{line(attribute.start())}: "
                        "audited code silences disallowed methods other than with an expectation"
                    )
            elif attribute.start() < production:
                problems.append(
                    f"{relative}:{line(attribute.start())}: "
                    "disallowed methods silenced outside audited code"
                )
        if relative.startswith(CTRL_SOURCES) and relative != CTRL_INSPECTION:
            for usage in INSPECTION.finditer(text, 0, production):
                problems.append(
                    f"{relative}:{line(usage.start())}: "
                    "bundle opened for inspection outside the inspection module"
                )
        if relative.startswith(CLOCK_FREE):
            code = COMMENT.sub(lambda comment: " " * len(comment.group()), text)
            for usage in CLOCK.finditer(code, 0, production):
                problems.append(f"{relative}:{line(usage.start())}: clock read in a clock-free crate")
    return problems


def production_end(text: str) -> int:
    """Offset where the test module that ends `text` begins, or the end of `text`."""
    for module in TEST_MODULE.finditer(text):
        depth = 0
        for offset in range(module.end() - 1, len(text)):
            if text[offset] == "{":
                depth += 1
            elif text[offset] == "}":
                depth -= 1
                if depth == 0:
                    if not text[offset + 1 :].strip():
                        return module.start()
                    break
    return len(text)


def main() -> int:
    problems = find_problems(PROJECT)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
