//! UI tests of the `trusted_calls` lint against the fixtures in `ui/` and `examples/`.

use std::path::Path;

fn use_fixture_policy() {
    let policy = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/trusted-calls.toml");
    // SAFETY: Both tests set the same value before starting compiler processes.
    unsafe { std::env::set_var("TRUSTED_CALLS_POLICY", policy) };
}

#[test]
fn ui() {
    use_fixture_policy();
    dylint_testing::ui_test(env!("CARGO_PKG_NAME"), "ui");
}

#[test]
fn examples() {
    use_fixture_policy();
    dylint_testing::ui_test_examples(env!("CARGO_PKG_NAME"));
}
