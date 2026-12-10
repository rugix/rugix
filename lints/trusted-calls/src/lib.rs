//! Checks that only approved callers use the functions that `trusted-calls.toml`
//! restricts, and that crates cannot hide code from this check.
//!
//! The lint runs on every library and binary target of the workspace, with all features,
//! and reports problems as hard errors, which `#[allow]` and `#[expect]` cannot suppress.
//! For each crate, it checks:
//!
//! - Every use of a restricted function, as a call, a function value, a method call, or
//!   through a renamed import or a macro expansion, is inside an approved caller: the
//!   function that encloses the use, with closures counting as their parent. Uses in
//!   `const` and `static` initializers are never approved. No `use` item, including a
//!   re-export or a glob import, may import a restricted function; callers name it by its
//!   path.
//! - Every approved caller in the crate exists, uses the function, and matches its hash.
//!   The hash covers the caller's visibility, its signature, its source tokens, the
//!   function after macro expansion as the compiler prints it, and the definition path of
//!   every path and method that it resolves, in order. The printed expansion normalizes
//!   only the locations that macros record: the literals of `line!()`, `column!()`, and
//!   `file!()`, and the line of the call in literals of dependencies' macros, such as the
//!   callsite names of `tracing`. Edits, including a changed macro of the crate, a
//!   changed included file, or a rebound import, therefore change the hash; formatting,
//!   comments, and the position of the caller in its file do not. Updating a dependency
//!   whose macro the caller uses may change the hash too.
//! - An approved caller of a restricted function from another crate is itself restricted
//!   and a trivial wrapper: its body is exactly one call of the function with its
//!   parameters in order, without macros. The policy then pins the wrappers' callers,
//!   which compute the arguments.
//! - Every function that the crate marks with `trusted_calls::restricted` has a policy
//!   entry, and every policy entry for the crate names a marked function.
//! - Confined items are used only in the modules that the policy allows, and those
//!   modules exist.
//! - If the crate can reach a restricted function, its sources use only the `cfg`
//!   predicates that the policy allows, so that no configuration that ships differs from
//!   the one that the lint checked. The check reads the crate's own source files; it
//!   assumes that macros from other crates emit no `cfg` predicates around the code that
//!   they receive.
//! - Core crates forbid `unsafe` code, and every crate of a workspace uses the workspace
//!   lints.
//!
//! If `TRUSTED_CALLS_REPORT_DIR` is set, each run writes the policy entries that it
//! resolved to that directory, tagged with `TRUSTED_CALLS_RUN`, which identifies the
//! check of the workspace. The `trusted-calls-report` binary then checks that the runs of
//! this check linted every target and together resolved every entry of the policy.

#![feature(rustc_private)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_hir_pretty;
extern crate rustc_lexer;
extern crate rustc_middle;
extern crate rustc_span;

pub mod policy;

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::path::Path;

use rustc_hir::Expr;
use rustc_hir::ExprKind;
use rustc_hir::HirId;
use rustc_hir::PatKind;
use rustc_hir::QPath;
use rustc_hir::def::DefKind;
use rustc_hir::def::Res;
use rustc_hir::def_id::DefId;
use rustc_hir::def_id::LocalDefId;
use rustc_hir::intravisit::Visitor;
use rustc_lint::LateContext;
use rustc_lint::LateLintPass;
use rustc_middle::ty::TyCtxt;
use rustc_middle::ty::TypeckResults;
use rustc_middle::ty::Visibility;
use rustc_span::FileName;
use rustc_span::Span;
use rustc_span::Symbol;
use rustc_span::def_id::LOCAL_CRATE;

use crate::policy::EntryKey;
use crate::policy::LoadedPolicy;
use crate::policy::Report;

dylint_linting::dylint_library!();

extern crate rustc_lint;
extern crate rustc_session;

dylint_linting::declare_lint! {
    /// ### What it does
    ///
    /// Checks the call-site policy in `trusted-calls.toml`, see the crate documentation.
    ///
    /// ### Why is this bad?
    ///
    /// The restricted functions create values that widen what a device trusts. Only
    /// reviewed callers may create them.
    pub TRUSTED_CALLS,
    Deny,
    "restricted functions are used only by the callers that `trusted-calls.toml` approves"
}

rustc_session::impl_lint_pass!(TrustedCalls => [TRUSTED_CALLS]);

/// Register the lint, and the policy file and environment as inputs of every checked
/// crate, so that changing them checks the crates again.
///
/// This runs before the compiler writes its dependency information, which a lint pass
/// would be too late for.
#[allow(clippy::no_mangle_with_rust_abi)]
#[unsafe(no_mangle)]
pub fn register_lints(sess: &rustc_session::Session, lint_store: &mut rustc_lint::LintStore) {
    dylint_linting::init_config(sess);
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    if let Some(path) = policy::find_policy(Path::new(&manifest_dir)) {
        sess.file_depinfo
            .lock()
            .insert(Symbol::intern(&path.to_string_lossy()));
    }
    for var in [policy::POLICY_ENV, policy::REPORT_DIR_ENV, policy::RUN_ENV] {
        let value = std::env::var(var).ok().map(|value| Symbol::intern(&value));
        sess.env_depinfo.lock().insert((Symbol::intern(var), value));
    }
    lint_store.register_lints(&[TRUSTED_CALLS]);
    lint_store.register_late_lint_pass(Box::new(|_| Box::new(TrustedCalls::default())));
}

/// State of the lint for one crate.
#[derive(Default)]
pub struct TrustedCalls {
    state: Option<State>,
}

struct State {
    policy: LoadedPolicy,
    /// Approved callers of each restricted function.
    approved: BTreeMap<String, BTreeSet<String>>,
    /// Restricted functions and the callers that used them.
    used: BTreeSet<(String, String)>,
    /// Policy entries that this run resolved.
    resolved: BTreeSet<EntryKey>,
}

impl<'tcx> LateLintPass<'tcx> for TrustedCalls {
    fn check_crate(&mut self, cx: &LateContext<'tcx>) {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
        let Some(path) = policy::find_policy(Path::new(&manifest_dir)) else {
            cx.tcx
                .dcx()
                .err(format!("no `{}` found for this crate", policy::POLICY_FILE));
            return;
        };
        match policy::load_policy(&path) {
            Ok(policy) => {
                let approved = policy
                    .policy
                    .restricted
                    .iter()
                    .map(|restricted| {
                        (
                            restricted.function.clone(),
                            restricted
                                .callers
                                .iter()
                                .map(|caller| caller.function.clone())
                                .collect(),
                        )
                    })
                    .collect();
                self.state = Some(State {
                    policy,
                    approved,
                    used: BTreeSet::new(),
                    resolved: BTreeSet::new(),
                });
            }
            Err(error) => {
                cx.tcx.dcx().err(error);
            }
        }
    }

    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        let Some(state) = &mut self.state else {
            return;
        };
        let (def_id, type_relative) = match expr.kind {
            ExprKind::Path(ref qpath) => match cx.qpath_res(qpath, expr.hir_id) {
                Res::Def(_, def_id) => (def_id, !matches!(qpath, QPath::Resolved(..))),
                _ => return,
            },
            ExprKind::MethodCall(..) => {
                match cx.typeck_results().type_dependent_def_id(expr.hir_id) {
                    Some(def_id) => (def_id, true),
                    None => return,
                }
            }
            _ => return,
        };
        let tcx = cx.tcx;
        let path = def_path(tcx, def_id);
        if let Some(approved) = state.approved.get(&path) {
            let owner = tcx.hir_enclosing_body_owner(expr.hir_id);
            let root = tcx.typeck_root_def_id(owner.to_def_id());
            let caller = def_path(tcx, root);
            let is_fn = matches!(tcx.def_kind(root), DefKind::Fn | DefKind::AssocFn);
            if is_fn && approved.contains(&caller) {
                state.used.insert((path.clone(), caller));
            } else {
                error(
                    tcx,
                    expr.span,
                    format!(
                        "`{caller}` uses the restricted function `{path}`, which \
                         `trusted-calls.toml` does not approve for it"
                    ),
                );
            }
        }
        // Resolved paths are checked by `check_path`, which also sees types and imports.
        if type_relative {
            check_confined(tcx, state, &path, expr.hir_id, expr.span);
        }
    }

    fn check_path(&mut self, cx: &LateContext<'tcx>, path: &rustc_hir::Path<'tcx>, hir_id: HirId) {
        let Some(state) = &mut self.state else {
            return;
        };
        if let Res::Def(_, def_id) = path.res {
            let item = def_path(cx.tcx, def_id);
            match use_kind(cx.tcx, hir_id) {
                Some(rustc_hir::UseKind::Glob) => {
                    for function in glob_imports(cx.tcx, def_id, hir_id) {
                        if state.approved.contains_key(&function) {
                            error(
                                cx.tcx,
                                path.span,
                                format!(
                                    "glob import brings the restricted function `{function}` \
                                     into scope; import the items that you need instead"
                                ),
                            );
                        }
                    }
                }
                Some(_) if state.approved.contains_key(&item) => error(
                    cx.tcx,
                    path.span,
                    format!(
                        "`use` imports the restricted function `{item}`; name it by its path \
                         in its approved callers instead"
                    ),
                ),
                _ => {}
            }
            check_confined(cx.tcx, state, &item, hir_id, path.span);
        }
    }

    fn check_crate_post(&mut self, cx: &LateContext<'tcx>) {
        let Some(state) = &mut self.state else {
            return;
        };
        let tcx = cx.tcx;
        let krate = tcx.crate_name(LOCAL_CRATE).to_string();
        let functions = local_functions(tcx);
        check_markers(tcx, state, &krate, &functions);
        check_callers(tcx, state, &krate, &functions);
        resolve_confined(tcx, state, &krate);
        check_core(tcx, state, &krate);
        check_manifest(tcx);
        check_cfgs(tcx, state, &krate);
        write_report(tcx, state, &krate);
    }
}

/// The kind of import, if `hir_id` is a `use` item.
fn use_kind(tcx: TyCtxt<'_>, hir_id: HirId) -> Option<rustc_hir::UseKind> {
    match tcx.hir_node(hir_id) {
        rustc_hir::Node::Item(rustc_hir::Item {
            kind: rustc_hir::ItemKind::Use(_, kind),
            ..
        }) => Some(*kind),
        _ => None,
    }
}

/// Definition paths of the items that a glob import of `module` at `hir_id` brings into
/// scope.
fn glob_imports(tcx: TyCtxt<'_>, module: DefId, hir_id: HirId) -> Vec<String> {
    if tcx.def_kind(module) != DefKind::Mod {
        return Vec::new();
    }
    let children = match module.as_local() {
        Some(local) => tcx.module_children_local(local),
        None => tcx.module_children(module),
    };
    let importer = tcx.parent_module(hir_id).to_def_id();
    children
        .iter()
        .filter(|child| child.vis.is_accessible_from(importer, tcx))
        .filter_map(|child| child.res.opt_def_id())
        .map(|def_id| def_path(tcx, def_id))
        .collect()
}

/// Emit a hard error, which lint attributes cannot suppress.
fn error(tcx: TyCtxt<'_>, span: Span, message: String) {
    tcx.dcx().struct_span_err(span, message).emit();
}

/// Definition path of `def_id`: the crate name and the path of the definition, without
/// generic arguments, independently of re-exports.
pub fn def_path(tcx: TyCtxt<'_>, def_id: DefId) -> String {
    let path = rustc_middle::ty::print::with_no_visible_paths!(
        rustc_middle::ty::print::with_no_trimmed_paths!(tcx.def_path_str(def_id))
    );
    let path = if def_id.is_local() {
        let krate = tcx.crate_name(LOCAL_CRATE);
        if path.is_empty() {
            krate.to_string()
        } else {
            format!("{krate}::{path}")
        }
    } else {
        path
    };
    strip_generics(&path)
}

/// Remove generic arguments, such as `::<'a, T>`, from a printed path.
fn strip_generics(path: &str) -> String {
    let mut result = String::with_capacity(path.len());
    let mut depth = 0usize;
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        if depth == 0 && c == ':' && result.ends_with(':') && chars.peek() == Some(&'<') {
            result.pop();
            chars.next();
            depth = 1;
            continue;
        }
        if depth > 0 {
            match c {
                '<' => depth += 1,
                '>' => depth -= 1,
                _ => {}
            }
            continue;
        }
        result.push(c);
    }
    result
}

/// Local functions with bodies, by their definition paths.
fn local_functions(tcx: TyCtxt<'_>) -> BTreeMap<String, LocalDefId> {
    tcx.hir_body_owners()
        .filter(|def_id| matches!(tcx.def_kind(*def_id), DefKind::Fn | DefKind::AssocFn))
        .map(|def_id| (def_path(tcx, def_id.to_def_id()), def_id))
        .collect()
}

/// Whether `def_id` carries the `trusted_calls::restricted` marker.
fn is_marked(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    let tool = Symbol::intern("trusted_calls");
    let marker = Symbol::intern("restricted");
    #[expect(
        deprecated,
        reason = "the marker is a tool attribute, which is not parsed"
    )]
    let attrs = tcx.get_all_attrs(def_id);
    attrs.iter().any(|attr| attr.path_matches(&[tool, marker]))
}

/// Check that the marked functions of the crate and its policy entries agree.
fn check_markers(
    tcx: TyCtxt<'_>,
    state: &mut State,
    krate: &str,
    functions: &BTreeMap<String, LocalDefId>,
) {
    for (path, def_id) in functions {
        if is_marked(tcx, def_id.to_def_id()) && !state.approved.contains_key(path) {
            error(
                tcx,
                tcx.def_span(*def_id),
                format!(
                    "`{path}` is marked as restricted, but `trusted-calls.toml` has no entry for it"
                ),
            );
        }
    }
    for function in state.approved.keys() {
        if policy::crate_of(function) != krate {
            continue;
        }
        match functions.get(function) {
            Some(def_id) if is_marked(tcx, def_id.to_def_id()) => {
                state.resolved.insert(EntryKey::Restricted {
                    function: function.clone(),
                });
            }
            Some(def_id) => error(
                tcx,
                tcx.def_span(*def_id),
                format!(
                    "`{function}` is restricted in `trusted-calls.toml`, but not marked as restricted"
                ),
            ),
            None => {
                tcx.dcx().err(format!(
                    "`trusted-calls.toml` restricts `{function}`, which this crate does not define"
                ));
            }
        }
    }
}

/// Check the approved callers of the crate.
fn check_callers(
    tcx: TyCtxt<'_>,
    state: &mut State,
    krate: &str,
    functions: &BTreeMap<String, LocalDefId>,
) {
    let entries = state
        .policy
        .policy
        .restricted
        .iter()
        .flat_map(|restricted| {
            restricted
                .callers
                .iter()
                .map(move |caller| (restricted.function.clone(), caller.clone()))
        })
        .filter(|(_, caller)| policy::crate_of(&caller.function) == krate)
        .collect::<Vec<_>>();
    for (function, caller) in entries {
        let Some(def_id) = functions.get(&caller.function) else {
            tcx.dcx().err(format!(
                "`trusted-calls.toml` approves `{}` for `{function}`, but this crate has no such function",
                caller.function
            ));
            continue;
        };
        let span = tcx.def_span(*def_id);
        let mut ok = true;
        let hash = caller_hash(tcx, *def_id);
        if hash != caller.hash {
            ok = false;
            error(
                tcx,
                span,
                format!(
                    "`{}` changed since `trusted-calls.toml` approved it for `{function}`: \
                     review the change and update its hash to \"{hash}\"",
                    caller.function
                ),
            );
        }
        if !state
            .used
            .contains(&(function.clone(), caller.function.clone()))
        {
            ok = false;
            error(
                tcx,
                span,
                format!(
                    "`trusted-calls.toml` approves `{}` for `{function}`, which it does not use",
                    caller.function
                ),
            );
        }
        if policy::crate_of(&function) != krate {
            if !state.approved.contains_key(&caller.function) {
                ok = false;
                error(
                    tcx,
                    span,
                    format!(
                        "`{}` uses `{function}` from another crate, so it must itself be \
                         restricted, with its callers approved in `trusted-calls.toml`",
                        caller.function
                    ),
                );
            }
            if !is_trivial_wrapper(tcx, *def_id, &function) {
                ok = false;
                error(
                    tcx,
                    span,
                    format!(
                        "`{}` uses `{function}` from another crate, so its body must be \
                         exactly one call of it with its parameters in order",
                        caller.function
                    ),
                );
            }
        }
        if ok {
            state.resolved.insert(EntryKey::Caller {
                function,
                caller: caller.function,
            });
        }
    }
}

/// Hash of a function, see the crate documentation.
pub fn caller_hash(tcx: TyCtxt<'_>, def_id: LocalDefId) -> String {
    let visibility = match tcx.visibility(def_id.to_def_id()) {
        Visibility::Public => "pub".to_owned(),
        Visibility::Restricted(module) => format!("pub(in {})", def_path(tcx, module)),
    };
    let signature = rustc_middle::ty::print::with_no_visible_paths!(
        rustc_middle::ty::print::with_no_trimmed_paths!(format!(
            "{}",
            tcx.fn_sig(def_id).skip_binder()
        ))
    );
    let source = source_tokens(tcx, def_id);
    let body = tcx.hir_body_owned_by(def_id);
    let mut collector = PathCollector {
        tcx,
        typeck: tcx.typeck(def_id),
        paths: Vec::new(),
        locations: HashMap::new(),
    };
    for param in body.params {
        collector.visit_pat(param.pat);
    }
    collector.visit_expr(body.value);
    let expanded = print_expanded(tcx, def_id, &collector.locations);
    let input = format!(
        "{visibility}\n{signature}\n{source}\n{expanded}\n{}",
        collector.paths.join("\n")
    );
    policy::sha256_hex(input.as_bytes())
}

/// The tokens of the source of `def_id`, without whitespace and comments.
fn source_tokens(tcx: TyCtxt<'_>, def_id: LocalDefId) -> String {
    let span = tcx
        .hir_span_with_body(tcx.local_def_id_to_hir_id(def_id))
        .source_callsite();
    let source = tcx
        .sess
        .source_map()
        .span_to_snippet(span)
        .unwrap_or_default();
    let mut tokens = Vec::new();
    let mut offset = 0usize;
    for token in rustc_lexer::tokenize(&source, rustc_lexer::FrontmatterAllowed::No) {
        let len = token.len as usize;
        match token.kind {
            rustc_lexer::TokenKind::Whitespace
            | rustc_lexer::TokenKind::LineComment { .. }
            | rustc_lexer::TokenKind::BlockComment { .. } => {}
            _ => tokens.push(&source[offset..offset + len]),
        }
        offset += len;
    }
    tokens.join(" ")
}

/// Bracket a literal that records a location in the printed code: the start, then how
/// to normalize it, then [`LOCATION_BODY`], the literal, and the end.
const LOCATION_START: &str = "\u{0}";
const LOCATION_BODY: &str = "\u{2}";
const LOCATION_END: &str = "\u{1}";

/// How the printed code normalizes a literal that records where a macro was called.
#[derive(Debug, Clone, Copy)]
enum Location {
    /// A literal of `line!()`, `column!()`, or `file!()`, which records only the
    /// location.
    Whole,
    /// A literal of a dependency's macro, in which the line of the call is replaced.
    Line(usize),
}

/// Print the function `def_id` as the compiler sees it after macro expansion, without
/// attributes, and with the `locations` normalized.
fn print_expanded(
    tcx: TyCtxt<'_>,
    def_id: LocalDefId,
    locations: &HashMap<HirId, Location>,
) -> String {
    let item_ids = [rustc_hir::ItemId {
        owner_id: rustc_hir::OwnerId { def_id },
    }];
    let module = rustc_hir::Mod {
        spans: rustc_hir::ModSpans {
            inner_span: rustc_span::DUMMY_SP,
            inject_use_span: rustc_span::DUMMY_SP,
        },
        item_ids: &item_ids,
    };
    let printed = rustc_hir_pretty::print_crate(
        tcx.sess.source_map(),
        &module,
        FileName::Custom(String::new()),
        String::new(),
        &|_| &[],
        &LocationAnn { tcx, locations },
    );
    let mut result = String::with_capacity(printed.len());
    let mut rest = printed.as_str();
    while let Some(start) = rest.find(LOCATION_START) {
        result.push_str(&rest[..start]);
        rest = &rest[start + LOCATION_START.len()..];
        let end = rest.find(LOCATION_END).unwrap_or(rest.len());
        let (header, literal) = rest[..end].split_once(LOCATION_BODY).unwrap_or(("", ""));
        match header
            .strip_prefix('L')
            .and_then(|line| line.parse::<usize>().ok())
        {
            Some(line) => result.push_str(&replace_number(literal, line, "<line>")),
            None => result.push_str("<location>"),
        }
        rest = rest.get(end + LOCATION_END.len()..).unwrap_or("");
    }
    result.push_str(rest);
    result
}

/// Replace the decimal runs in `text` that equal `number` with `replacement`.
fn replace_number(text: &str, number: usize, replacement: &str) -> String {
    let number = number.to_string();
    let mut result = String::with_capacity(text.len());
    let mut digits = String::new();
    for c in text.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        if digits == number {
            result.push_str(replacement);
        } else {
            result.push_str(&digits);
        }
        digits.clear();
        result.push(c);
    }
    result.pop();
    result
}

/// Prints items through the compiler and brackets the literals that record locations.
struct LocationAnn<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    locations: &'a HashMap<HirId, Location>,
}

impl rustc_hir_pretty::PpAnn for LocationAnn<'_, '_> {
    fn nested(&self, state: &mut rustc_hir_pretty::State<'_>, nested: rustc_hir_pretty::Nested) {
        use rustc_hir_pretty::Nested;
        // The module lists the function as an item; associated functions print as such.
        let nested = match nested {
            Nested::Item(id) => match self.tcx.hir_node_by_def_id(id.owner_id.def_id) {
                rustc_hir::Node::ImplItem(_) => Nested::ImplItem(rustc_hir::ImplItemId {
                    owner_id: id.owner_id,
                }),
                rustc_hir::Node::TraitItem(_) => Nested::TraitItem(rustc_hir::TraitItemId {
                    owner_id: id.owner_id,
                }),
                _ => Nested::Item(id),
            },
            nested => nested,
        };
        let cx: &dyn rustc_hir::intravisit::HirTyCtxt<'_> = &self.tcx;
        rustc_hir_pretty::PpAnn::nested(&cx, state, nested);
    }

    fn pre(&self, state: &mut rustc_hir_pretty::State<'_>, node: rustc_hir_pretty::AnnNode<'_>) {
        if let rustc_hir_pretty::AnnNode::Expr(expr) = node
            && let Some(location) = self.locations.get(&expr.hir_id)
        {
            let header = match location {
                Location::Whole => "W".to_owned(),
                Location::Line(line) => format!("L{line}"),
            };
            state.word(format!("{LOCATION_START}{header}{LOCATION_BODY}"));
        }
    }

    fn post(&self, state: &mut rustc_hir_pretty::State<'_>, node: rustc_hir_pretty::AnnNode<'_>) {
        if let rustc_hir_pretty::AnnNode::Expr(expr) = node
            && self.locations.contains_key(&expr.hir_id)
        {
            state.word(LOCATION_END);
        }
    }
}

/// The location that a literal at `span` records, if a macro created it to record where
/// it was called.
///
/// Such literals would tie the hash to the position of the caller in its file. Only
/// `line!()`, `column!()`, and `file!()` give their literal the span of the outermost
/// macro call, whose context is the root, so a root literal whose source is not a literal
/// records a location. In literals of macros of dependencies, such as the callsite names
/// of `tracing`, only the line of the call is replaced. Other literals, including those
/// of `include_str!()`, `env!()`, and `concat!()`, remain.
fn location_of(tcx: TyCtxt<'_>, span: Span) -> Option<Location> {
    let source_map = tcx.sess.source_map();
    if span.ctxt().is_root() {
        let snippet = source_map.span_to_snippet(span).unwrap_or_default();
        let mut tokens = rustc_lexer::tokenize(&snippet, rustc_lexer::FrontmatterAllowed::No)
            .filter(|token| token.kind != rustc_lexer::TokenKind::Whitespace);
        let is_literal = matches!(
            (tokens.next().map(|token| token.kind), tokens.next()),
            (
                Some(rustc_lexer::TokenKind::Literal { .. } | rustc_lexer::TokenKind::Ident),
                None
            )
        );
        return (!is_literal).then_some(Location::Whole);
    }
    from_dependency_macro(tcx, span)
        .then(|| Location::Line(source_map.lookup_char_pos(span.source_callsite().lo()).line))
}

/// Whether `span` comes from a macro of a dependency, other than the standard library.
fn from_dependency_macro(tcx: TyCtxt<'_>, span: Span) -> bool {
    let mut ctxt = span.ctxt();
    while !ctxt.is_root() {
        let expansion = ctxt.outer_expn_data();
        if let Some(def_id) = expansion.macro_def_id
            && !def_id.is_local()
            && !matches!(
                tcx.crate_name(def_id.krate).as_str(),
                "core" | "alloc" | "std" | "proc_macro"
            )
        {
            return true;
        }
        ctxt = expansion.call_site.ctxt();
    }
    false
}

/// Collects the definition paths that a body and its nested items resolve, in order, and
/// the literals that record locations, see [`location_of`].
struct PathCollector<'tcx> {
    tcx: TyCtxt<'tcx>,
    typeck: &'tcx TypeckResults<'tcx>,
    paths: Vec<String>,
    locations: HashMap<HirId, Location>,
}

impl<'tcx> Visitor<'tcx> for PathCollector<'tcx> {
    type NestedFilter = rustc_middle::hir::nested_filter::All;

    fn maybe_tcx(&mut self) -> TyCtxt<'tcx> {
        self.tcx
    }

    fn visit_nested_body(&mut self, id: rustc_hir::BodyId) {
        let outer = self.typeck;
        self.typeck = self.tcx.typeck_body(id);
        self.visit_body(self.tcx.hir_body(id));
        self.typeck = outer;
    }

    fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
        match expr.kind {
            ExprKind::Path(ref qpath) => {
                if let Res::Def(_, def_id) = self.typeck.qpath_res(qpath, expr.hir_id) {
                    self.paths.push(def_path(self.tcx, def_id));
                }
            }
            ExprKind::MethodCall(..) => {
                if let Some(def_id) = self.typeck.type_dependent_def_id(expr.hir_id) {
                    self.paths.push(def_path(self.tcx, def_id));
                }
            }
            ExprKind::Lit(_) => {
                if let Some(location) = location_of(self.tcx, expr.span) {
                    self.locations.insert(expr.hir_id, location);
                }
            }
            _ => {}
        }
        rustc_hir::intravisit::walk_expr(self, expr);
    }

    fn visit_path(&mut self, path: &rustc_hir::Path<'tcx>, _hir_id: HirId) {
        if let Res::Def(_, def_id) = path.res {
            self.paths.push(def_path(self.tcx, def_id));
        }
        rustc_hir::intravisit::walk_path(self, path);
    }
}

/// Whether the body of `def_id` is exactly one call of `function` with its parameters in
/// order, without macros.
fn is_trivial_wrapper(tcx: TyCtxt<'_>, def_id: LocalDefId, function: &str) -> bool {
    let body = tcx.hir_body_owned_by(def_id);
    let ExprKind::Block(block, _) = body.value.kind else {
        return false;
    };
    let (true, Some(call)) = (block.stmts.is_empty(), block.expr) else {
        return false;
    };
    let typeck = tcx.typeck(def_id);
    let (callee, args) = match call.kind {
        ExprKind::Call(callee, args) => match callee.kind {
            ExprKind::Path(ref qpath) => (typeck.qpath_res(qpath, callee.hir_id), args),
            _ => return false,
        },
        _ => return false,
    };
    let Res::Def(_, callee) = callee else {
        return false;
    };
    if def_path(tcx, callee) != function || args.len() != body.params.len() {
        return false;
    }
    if call.span.from_expansion() {
        return false;
    }
    body.params.iter().zip(args).all(|(param, arg)| {
        let PatKind::Binding(_, binding, _, None) = param.pat.kind else {
            return false;
        };
        matches!(
            arg.kind,
            ExprKind::Path(QPath::Resolved(None, path)) if path.res == Res::Local(binding)
        ) && !arg.span.from_expansion()
    })
}

/// Check a use of `item` against the confinements that apply to the crate.
fn check_confined(tcx: TyCtxt<'_>, state: &State, item: &str, hir_id: HirId, span: Span) {
    let krate = tcx.crate_name(LOCAL_CRATE);
    for confined in &state.policy.policy.confined {
        if !confined.items.iter().any(|confined| confined == item)
            || !confined
                .crates
                .iter()
                .any(|name| name.as_str() == krate.as_str())
        {
            continue;
        }
        let module = def_path(tcx, tcx.parent_module(hir_id).to_def_id());
        if !confined
            .modules
            .iter()
            .any(|allowed| policy::is_within(&module, allowed))
        {
            error(
                tcx,
                span,
                format!(
                    "`{module}` uses `{item}`, which `trusted-calls.toml` confines: {}",
                    confined.reason
                ),
            );
        }
    }
}

/// Record the confined items that resolve in this crate or its dependencies, and the
/// modules of confinements that resolve in this crate.
fn resolve_confined(tcx: TyCtxt<'_>, state: &mut State, krate: &str) {
    let confinements = state
        .policy
        .policy
        .confined
        .iter()
        .filter(|confined| confined.crates.iter().any(|name| name == krate))
        .cloned()
        .collect::<Vec<_>>();
    for module in confinements
        .iter()
        .flat_map(|confined| confined.modules.iter())
        .filter(|module| policy::crate_of(module) == krate)
    {
        let is_module = resolve_def_path(tcx, module)
            .is_some_and(|def_id| tcx.def_kind(def_id) == DefKind::Mod);
        if is_module {
            state.resolved.insert(EntryKey::ConfinedModule {
                module: module.clone(),
            });
        } else {
            tcx.dcx().err(format!(
                "`trusted-calls.toml` allows confined items in `{module}`, which is not a \
                 module"
            ));
        }
    }
    let items = confinements
        .iter()
        .flat_map(|confined| confined.items.iter().cloned())
        .collect::<Vec<_>>();
    for item in items {
        if resolve_def_path(tcx, &item).is_some() {
            state.resolved.insert(EntryKey::Confined { item });
        } else if policy::crate_of(&item) == krate
            || tcx
                .crates(())
                .iter()
                .any(|cnum| tcx.crate_name(*cnum).as_str() == policy::crate_of(&item))
        {
            tcx.dcx().err(format!(
                "`trusted-calls.toml` confines `{item}`, which does not exist"
            ));
        }
    }
}

/// Resolve a definition path in the local crate or one of its dependencies.
pub fn resolve_def_path(tcx: TyCtxt<'_>, path: &str) -> Option<DefId> {
    let mut segments = path.split("::");
    let krate = segments.next()?;
    let root = if tcx.crate_name(LOCAL_CRATE).as_str() == krate {
        LOCAL_CRATE
    } else {
        *tcx.crates(())
            .iter()
            .find(|cnum| tcx.crate_name(**cnum).as_str() == krate)?
    };
    let mut current = root.as_def_id();
    for segment in segments {
        let next = children(tcx, current).into_iter().find(|child| {
            tcx.opt_item_name(*child)
                .is_some_and(|name| name.as_str() == segment)
        })?;
        current = next;
    }
    (def_path(tcx, current) == path).then_some(current)
}

/// Children of a module, type, or trait: their items, or their inherent associated
/// items.
fn children(tcx: TyCtxt<'_>, def_id: DefId) -> Vec<DefId> {
    match tcx.def_kind(def_id) {
        DefKind::Mod => {
            if let Some(local) = def_id.as_local() {
                tcx.hir_module_free_items(rustc_hir::def_id::LocalModDefId::new_unchecked(local))
                    .map(|item| item.owner_id.to_def_id())
                    .collect()
            } else {
                tcx.module_children(def_id)
                    .iter()
                    .filter_map(|child| child.res.opt_def_id())
                    .collect()
            }
        }
        DefKind::Struct | DefKind::Enum | DefKind::Union => tcx
            .inherent_impls(def_id)
            .iter()
            .flat_map(|impl_id| tcx.associated_item_def_ids(*impl_id).iter().copied())
            .collect(),
        DefKind::Trait => tcx.associated_item_def_ids(def_id).to_vec(),
        _ => Vec::new(),
    }
}

/// Check that core crates forbid `unsafe` code.
fn check_core(tcx: TyCtxt<'_>, state: &State, krate: &str) {
    let Some(core) = &state.policy.policy.core else {
        return;
    };
    if !core.crates.iter().any(|name| name == krate) {
        return;
    }
    let level = tcx
        .lint_level_spec_at_node(rustc_lint::builtin::UNSAFE_CODE, rustc_hir::CRATE_HIR_ID)
        .level();
    if level != rustc_lint::Level::Forbid {
        tcx.dcx().err(format!(
            "core crate `{krate}` must forbid `unsafe` code with `#![forbid(unsafe_code)]`"
        ));
    }
}

/// Check that a member crate of a workspace uses the workspace lints.
fn check_manifest(tcx: TyCtxt<'_>) {
    let Ok(dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let path = Path::new(&dir).join("Cargo.toml");
    let Ok(content) = std::fs::read_to_string(&path) else {
        return;
    };
    if let Err(problem) = check_manifest_content(&content) {
        tcx.dcx().err(format!("{}: {problem}", path.display()));
    }
}

/// Check that a manifest of a workspace member uses the workspace lints.
pub fn check_manifest_content(content: &str) -> Result<(), String> {
    let manifest: toml::Table = content
        .parse()
        .map_err(|error| format!("unable to parse the manifest: {error}"))?;
    if manifest.contains_key("workspace") {
        return Ok(());
    }
    let uses_workspace_lints = manifest
        .get("lints")
        .and_then(|lints| lints.get("workspace"))
        .and_then(|workspace| workspace.as_bool())
        == Some(true);
    if uses_workspace_lints {
        Ok(())
    } else {
        Err("the crate must use the workspace lints with `[lints] workspace = true`".to_owned())
    }
}

/// Check the `cfg` predicates in the sources of a crate that can reach a restricted
/// function.
fn check_cfgs(tcx: TyCtxt<'_>, state: &mut State, krate: &str) {
    let restricted_crates = state
        .approved
        .keys()
        .map(|function| policy::crate_of(function).to_owned())
        .collect::<BTreeSet<_>>();
    let reaches = restricted_crates.contains(krate)
        || tcx
            .crates(())
            .iter()
            .any(|cnum| restricted_crates.contains(tcx.crate_name(*cnum).as_str()));
    if !reaches {
        return;
    }
    let root = state.policy.root().to_owned();
    let files = tcx.sess.source_map().files().clone();
    for file in files.iter() {
        if file.cnum != LOCAL_CRATE {
            continue;
        }
        let FileName::Real(name) = &file.name else {
            continue;
        };
        let Some(local) = name.local_path() else {
            continue;
        };
        let relative = local
            .strip_prefix(&root)
            .unwrap_or(local)
            .to_string_lossy()
            .replace('\\', "/");
        let Some(src) = file.src.as_ref() else {
            continue;
        };
        for (offset, predicate, attributes) in cfg_predicates(src) {
            let normalized = policy::normalize_predicate(&predicate);
            // The lint's own predicate may only register the tool and its markers, so
            // that the checked code is the code that ships.
            let marker = normalized != DYLINT_PREDICATE
                || attributes
                    .as_deref()
                    .is_some_and(|attributes| MARKER_ATTRIBUTES.contains(&attributes));
            let allowed = marker
                && state
                    .policy
                    .policy
                    .cfg
                    .iter()
                    .any(|cfg| policy::normalize_predicate(&cfg.predicate) == normalized);
            if allowed {
                state.resolved.insert(EntryKey::Cfg {
                    predicate: normalized,
                });
            } else {
                let position = file.start_pos + rustc_span::BytePos(offset as u32);
                error(
                    tcx,
                    Span::with_root_ctxt(position, position),
                    format!(
                        "`cfg` predicate `{predicate}` is not allowed in `{relative}`: code \
                         that it configures out would escape the `trusted_calls` lint"
                    ),
                );
            }
        }
    }
}

/// The predicate that the lint sets while it checks a crate.
const DYLINT_PREDICATE: &str = "dylint_lib=\"trusted_calls\"";

/// The only attributes that [`DYLINT_PREDICATE`] may configure, without whitespace.
const MARKER_ATTRIBUTES: [&str; 2] = [
    "trusted_calls::restricted",
    "feature(register_tool),register_tool(trusted_calls)",
];

/// The predicates of `cfg`, `cfg!`, and `cfg_attr` in `src`, with their byte offsets and,
/// for `cfg_attr`, the attributes they configure, without whitespace.
pub fn cfg_predicates(src: &str) -> Vec<(usize, String, Option<String>)> {
    use rustc_lexer::TokenKind;
    let mut tokens = Vec::new();
    let mut offset = 0usize;
    for token in rustc_lexer::tokenize(src, rustc_lexer::FrontmatterAllowed::Yes) {
        let len = token.len as usize;
        let text = &src[offset..offset + len];
        match token.kind {
            TokenKind::Whitespace
            | TokenKind::LineComment { .. }
            | TokenKind::BlockComment { .. } => {}
            _ => tokens.push((offset, text)),
        }
        offset += len;
    }
    let mut predicates = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let (start, text) = tokens[index];
        let is_cfg = text == "cfg";
        let is_cfg_attr = text == "cfg_attr";
        if !is_cfg && !is_cfg_attr {
            index += 1;
            continue;
        }
        let mut open = index + 1;
        if is_cfg && tokens.get(open).is_some_and(|(_, text)| *text == "!") {
            open += 1;
        }
        if tokens.get(open).map(|(_, text)| *text) != Some("(") {
            index += 1;
            continue;
        }
        let mut depth = 0usize;
        let mut predicate = String::new();
        let mut attributes = None::<String>;
        for (_, text) in tokens.iter().skip(open) {
            match *text {
                "(" | "[" | "{" => {
                    depth += 1;
                    if depth == 1 {
                        continue;
                    }
                }
                ")" | "]" | "}" => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                "," if depth == 1 && is_cfg_attr && attributes.is_none() => {
                    attributes = Some(String::new());
                    continue;
                }
                _ => {}
            }
            match &mut attributes {
                Some(attributes) => attributes.push_str(text),
                None => predicate.push_str(text),
            }
        }
        predicates.push((start, predicate, attributes));
        // Predicates nested in the configured attributes are found as well.
        index += 1;
    }
    predicates
}

/// Write the policy entries that this run resolved, if a report directory is set.
fn write_report(tcx: TyCtxt<'_>, state: &State, krate: &str) {
    let Some(dir) = std::env::var_os(policy::REPORT_DIR_ENV) else {
        return;
    };
    let Ok(run) = std::env::var(policy::RUN_ENV) else {
        tcx.dcx().err(format!(
            "`{}` must be set together with `{}`",
            policy::RUN_ENV,
            policy::REPORT_DIR_ENV
        ));
        return;
    };
    let kind = if tcx
        .crate_types()
        .iter()
        .any(|kind| matches!(kind, rustc_session::config::CrateType::Executable))
    {
        "bin"
    } else {
        "lib"
    };
    let report = Report {
        krate: krate.to_owned(),
        policy_hash: state.policy.hash.clone(),
        run,
        resolved: state.resolved.clone(),
    };
    let dir = Path::new(&dir);
    let path = dir.join(policy::report_file_name(&format!("{krate}.{kind}")));
    let result = std::fs::create_dir_all(dir).and_then(|()| {
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&report).expect("reports serialize"),
        )
    });
    if let Err(error) = result {
        tcx.dcx()
            .err(format!("unable to write {}: {error}", path.display()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that predicates are found in attributes, `cfg_attr`, and `cfg!`, but not
    /// in comments or other uses of the name.
    #[test]
    fn cfg_predicates_are_found() {
        let src = r#"
            #[cfg(test)]
            mod tests {}
            #[cfg_attr(not(unix), allow(dead_code))]
            // #[cfg(hidden)]
            fn f() -> bool { cfg!(target_arch = "x86_64") && cfg.is_some() }
            #![cfg_attr(dylint_lib = "trusted_calls", feature(register_tool))]
        "#;
        let predicates = cfg_predicates(src)
            .into_iter()
            .map(|(_, predicate, _)| predicate)
            .collect::<Vec<_>>();
        assert_eq!(
            predicates,
            [
                "test",
                "not(unix)",
                "target_arch=\"x86_64\"",
                "dylint_lib=\"trusted_calls\""
            ]
        );
    }

    /// Verifies that generic arguments are removed from printed paths.
    #[test]
    fn generics_are_stripped() {
        assert_eq!(strip_generics("a::B::<'a, T>::c"), "a::B::c");
        assert_eq!(strip_generics("a::B::<Vec<u8>>::c"), "a::B::c");
        assert_eq!(strip_generics("<a::B as c::D>::e"), "<a::B as c::D>::e");
    }

    /// Verifies that only whole numbers equal to the line are replaced.
    #[test]
    fn line_numbers_are_replaced() {
        assert_eq!(
            replace_number("event src/a10.rs:100", 100, "<line>"),
            "event src/a10.rs:<line>"
        );
        assert_eq!(replace_number("1000 100", 100, "<line>"), "1000 <line>");
    }

    /// Verifies that member crates must use the workspace lints.
    #[test]
    fn manifests_use_workspace_lints() {
        assert!(
            check_manifest_content("[package]\nname = \"a\"\n[lints]\nworkspace = true\n").is_ok()
        );
        assert!(check_manifest_content("[package]\nname = \"a\"\n").is_err());
        assert!(check_manifest_content("[package]\nname = \"a\"\n[workspace]\n").is_ok());
    }
}
