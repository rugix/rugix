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
WORKSPACE = '[workspace.lints.clippy]\ndisallowed_methods = "deny"\n'
LINTS = '[package]\nname = "example"\n\n[lints]\nworkspace = true\n'
EXCEPTION = '#[expect(clippy::disallowed_methods, reason = "example")]\nfn convert() {}\n'


def test_module(body: str) -> str:
    return f"fn code() {{}}\n\n#[cfg(test)]\nmod tests {{\n{body}}}\n"


class TrustedCallTests(unittest.TestCase):
    def project(self, files: dict[str, str]) -> Path:
        directory = Path(tempfile.mkdtemp())
        files = {"clippy.toml": BANS, "Cargo.toml": WORKSPACE, **files}
        for path, content in files.items():
            (directory / path).parent.mkdir(parents=True, exist_ok=True)
            (directory / path).write_text(content)
        return directory

    def problems(self, source: str, path: str = "crates/apps/rugix-ctrl/src/daemon.rs"):
        project = self.project({"crates/apps/rugix-ctrl/Cargo.toml": LINTS, path: source})
        return CHECK.find_problems(project)

    def test_repository_passes(self):
        """The repository itself has no violations."""
        self.assertEqual(CHECK.find_problems(PROJECT), [])

    def test_exceptions_are_allowed_only_in_audited_and_test_code(self):
        """Exceptions in audited files, test modules, and integration tests pass."""
        self.assertEqual(self.problems(EXCEPTION, "crates/apps/rugix-ctrl/src/trust.rs"), [])
        self.assertEqual(self.problems(test_module(EXCEPTION)), [])
        self.assertEqual(self.problems(EXCEPTION, "crates/apps/rugix-ctrl/tests/install.rs"), [])

    def test_every_form_of_exception_is_reported(self):
        """Multi-line attributes, `cfg_attr`, crate-level attributes, and lint groups that
        silence the lint are reported outside audited code."""
        for source in [
            EXCEPTION,
            "#[allow(\n    clippy::disallowed_methods,\n)]\nfn convert() {}\n",
            "#[cfg_attr(test, allow(clippy::disallowed_methods))]\nfn convert() {}\n",
            "#![allow(clippy::disallowed_methods)]\n",
            "#[allow(clippy::all)]\nfn convert() {}\n",
            "#[allow(clippy::style)]\nfn convert() {}\n",
            "#[allow(warnings)]\nfn convert() {}\n",
        ]:
            self.assertEqual(len(self.problems(source)), 1, source)

    def test_audited_code_silences_the_lint_only_with_an_expectation(self):
        """Audited files may only expect the lint for single items."""
        audited = "crates/apps/rugix-ctrl/src/trust.rs"
        for source in [
            "#[allow(clippy::disallowed_methods)]\nfn convert() {}\n",
            "#![expect(clippy::disallowed_methods, reason = \"example\")]\n",
            "#[allow(warnings)]\nfn convert() {}\n",
            "#[expect(clippy::all, reason = \"example\")]\nfn convert() {}\n",
        ]:
            self.assertEqual(len(self.problems(source, audited)), 1, source)

    def test_only_a_final_test_module_is_exempt(self):
        """Production code after a test module, and test-only items, are not exempt."""
        after_tests = test_module("") + EXCEPTION
        self.assertEqual(len(self.problems(after_tests)), 1)
        test_item = f"#[cfg(test)]\nfn helper() {{}}\n{EXCEPTION}"
        self.assertEqual(len(self.problems(test_item)), 1)

    def test_ctrl_inspects_bundles_only_in_its_inspection_module(self):
        """Rugix Ctrl may open bundles for inspection only in `bundle/inspect.rs`."""
        source = "fn open(reader: BundleReader) { reader.inspect(); }\n"
        self.assertEqual(len(self.problems(source)), 1)
        mapped = "fn open(source: BundleSource) { BundleReader::start(source).map(BundleReader::inspect); }\n"
        self.assertEqual(len(self.problems(mapped)), 1)
        parsed = "fn open(parsed: ParsedBundle) { Some(parsed).map(ParsedBundle::inspect); }\n"
        self.assertEqual(len(self.problems(parsed)), 1)
        self.assertEqual(self.problems(source, CHECK.CTRL_INSPECTION), [])
        self.assertEqual(self.problems(test_module(source)), [])
        self.assertEqual(self.problems(source, "crates/apps/rugix-bundler/src/unpack.rs"), [])

    def test_weakened_configuration_is_reported(self):
        """Missing bans, a missing deny, and crates without workspace lints fail."""
        project = self.project({
            "clippy.toml": "disallowed-methods = []\n",
            "Cargo.toml": "[workspace]\n",
            "crates/apps/rugix-ctrl/Cargo.toml": '[package]\nname = "example"\n',
        })
        self.assertEqual(len(CHECK.find_problems(project)), len(CHECK.BANNED) + 2)


if __name__ == "__main__":
    unittest.main()

    def test_clock_free_crates_do_not_read_the_clock(self):
        """Clock reads in the PKI and bundle core are reported outside comments and tests."""
        path = "crates/libs/rugix-pki/src/verify.rs"
        for source in [
            "fn now() -> SystemTime { SystemTime::now() }\n",
            "fn now() { std::time::Instant::now(); }\n",
            "fn now() { jiff::Timestamp::now(); }\n",
        ]:
            self.assertEqual(len(self.problems(source, path)), 1, source)
        for source in [
            "//! let time = SystemTime::now();\nfn code() {}\n",
            test_module("fn now() { SystemTime::now(); }\n"),
        ]:
            self.assertEqual(self.problems(source, path), [], source)
        self.assertEqual(self.problems("fn now() { SystemTime::now(); }\n"), [])
