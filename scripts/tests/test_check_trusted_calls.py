"""Verify that the trusted-call check reports exceptions outside audited code."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "check_trusted_calls", PROJECT / "scripts/check_trusted_calls.py"
)
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

BANS = "disallowed-methods = [\n" + "".join(
    f'    {{ path = "{path}", reason = "test" }},\n' for path in CHECK.BANNED
) + "]\n"
LINTS = "[package]\nname = \"example\"\n\n[lints]\nworkspace = true\n"
EXCEPTION = "#[expect(clippy::disallowed_methods, reason = \"example\")]\nfn convert() {}\n"


class TrustedCallTests(unittest.TestCase):
    def project(self, files: dict[str, str]) -> Path:
        directory = Path(tempfile.mkdtemp())
        for path, content in {"clippy.toml": BANS, **files}.items():
            (directory / path).parent.mkdir(parents=True, exist_ok=True)
            (directory / path).write_text(content)
        return directory

    def test_repository_passes(self):
        """The repository itself has no violations."""
        self.assertEqual(CHECK.find_problems(PROJECT), [])

    def test_exceptions_are_allowed_only_in_audited_and_test_code(self):
        """Exceptions in audited files, test modules, and integration tests pass."""
        project = self.project({
            "crates/apps/rugix-ctrl/Cargo.toml": LINTS,
            "crates/apps/rugix-ctrl/src/trust.rs": EXCEPTION,
            "crates/apps/rugix-ctrl/src/other.rs": f"fn code() {{}}\n\n#[cfg(test)]\nmod tests {{\n{EXCEPTION}}}\n",
            "crates/apps/rugix-ctrl/tests/install.rs": EXCEPTION,
        })
        self.assertEqual(CHECK.find_problems(project), [])

    def test_violations_are_reported(self):
        """Exceptions elsewhere, missing bans, and crates without workspace lints fail."""
        project = self.project({
            "crates/apps/rugix-ctrl/Cargo.toml": "[package]\nname = \"example\"\n",
            "crates/apps/rugix-ctrl/src/daemon.rs": EXCEPTION,
            "crates/apps/rugix-ctrl/src/helper.rs": f"#[cfg(test)]\nfn helper() {{}}\n{EXCEPTION}",
        })
        (project / "clippy.toml").write_text("disallowed-methods = []\n")
        problems = CHECK.find_problems(project)
        self.assertEqual(len(problems), len(CHECK.BANNED) + 3, problems)


if __name__ == "__main__":
    unittest.main()
