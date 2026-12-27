use super::*;

#[test]
fn production_tools_modules_do_not_import_brain_or_core() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    let violations = scan_tools_module_from_crate_root(&root);

    assert!(
        violations.is_empty(),
        "production Tools modules must not depend on Brain or Core:\n{}",
        violations.join("\n")
    );
}
#[test]
fn tools_core_guard_detects_direct_alias_facade_and_parent_paths() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("lib.rs");
    let sources = [
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub(crate) mod tools {
                use crate::core::task::Task;
                fn reference() { let _: Task; let _: crate::core::task::Task; }
            }
        "#,
        r#"
            use crate::core as runtime;
            pub mod core { pub mod task { pub struct Task; } }
            pub(crate) mod tools { use crate::runtime::task::Task; }
        "#,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub mod task_lifecycle { pub use crate::core::task::Task; }
            pub(crate) mod tools { use crate::task_lifecycle::Task; }
        "#,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub mod compatibility { pub use crate::core::task as task_api; }
            pub(crate) mod tools { use crate::compatibility::task_api::Task; }
        "#,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub(crate) mod tools {
                mod nested { use super::super::core::task::Task; }
            }
        "#,
        r#"
            pub mod core { pub mod codec {} }
            pub(crate) mod tools {
                #[serde(with = "crate::core::codec")]
                struct Model;
            }
        "#,
        r#"
            pub mod core { pub trait Codec {} }
            pub(crate) mod tools {
                #[serde(bound = "T: crate::core::Codec, U: Clone")]
                struct Model<T, U>(T, U);
            }
        "#,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub(crate) mod tools { use super::core::task::Task; }
        "#,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub mod task_lifecycle { pub use crate::core::task::Task; }
            pub(crate) mod tools { use super::task_lifecycle::Task; }
        "#,
        r#"
            use crate as application;
            pub mod core { pub mod task { pub struct Task; } }
            pub(crate) mod tools { use crate::application::core::task::Task; }
        "#,
        r#"
            extern crate self as application;
            pub mod core { pub mod task { pub struct Task; } }
            pub(crate) mod tools { use application::core::task::Task; }
        "#,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub mod compatibility { pub use crate::core::task::Task; }
            pub(crate) mod tools { use crate::compatibility::Task; }
        "#,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            #[opaque::facade]
            pub mod compatibility {}
            pub(crate) mod tools { use crate::compatibility::Task; }
        "#,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub mod compatibility { define_core_facade!(); }
            pub(crate) mod tools { use crate::compatibility::Task; }
        "#,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub mod engine_facade { pub use crate::core as runtime; }
            pub mod compatibility {
                pub use crate::engine_facade::runtime::task::Task;
            }
            pub(crate) mod tools { use crate::compatibility::Task; }
        "#,
    ];

    for source in sources {
        fs::write(&root, source).unwrap();
        let violations = scan_tools_module_from_crate_root(&root);
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains("Core")),
            "Core dependency was not detected in {source}: {violations:?}"
        );
    }

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("lib.rs");
    fs::write(
        &root,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub mod compatibility;
            pub(crate) mod tools { use crate::compatibility::Task; }
        "#,
    )
    .unwrap();
    fs::write(
        directory.path().join("compatibility.rs"),
        "pub use crate::core::task::Task;",
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "external Core facade was not detected: {violations:?}"
    );

    fs::create_dir(directory.path().join("core")).unwrap();
    fs::write(
        &root,
        r#"
            pub mod core;
            pub mod compatibility { pub use crate::core::task as task_api; }
            pub(crate) mod tools { use crate::compatibility::task_api::Task; }
        "#,
    )
    .unwrap();
    fs::write(directory.path().join("core/mod.rs"), "pub mod task;").unwrap();
    fs::write(directory.path().join("core/task.rs"), "pub struct Task;").unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "external Core submodule alias was not detected: {violations:?}"
    );
}
#[test]
fn tools_core_guard_tracks_core_bearing_contract_items_without_tainting_siblings() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("lib.rs");
    let imports = [
        ("use crate::contracts::goal_turn::GoalTurnError;", true),
        (
            "use crate::contracts::goal_turn::WorkspaceObservation;",
            true,
        ),
        ("use crate::contracts::goal_turn::GoalTurnResult;", true),
        (
            "use crate::contracts::goal_turn::BoundedDecisionSource;",
            true,
        ),
        ("use crate::contracts::goal_turn::WorkspaceAction;", false),
        (
            "use crate::contracts::process_execution::ProcessResult;",
            false,
        ),
        (
            "use crate::contracts::process_execution::ProcessExecutionProfile;",
            false,
        ),
        (
            "use crate::contracts::process_execution::ProcessOutcome;",
            false,
        ),
        (
            "use crate::contracts::process_execution::ProcessResource;",
            false,
        ),
    ];

    for (import, should_reject) in imports {
        fs::write(
            &root,
            format!(
                r#"
                    pub mod task_lifecycle {{
                        pub struct WorkspaceReadError;
                        pub struct TurnOutcome;
                    }}
                    pub mod contracts {{
                        pub mod goal_turn {{
                            use crate::task_lifecycle::{{TurnOutcome, WorkspaceReadError}};
                            pub enum GoalTurnError {{ Read(WorkspaceReadError) }}
                            pub struct WorkspaceObservation {{ pub error: GoalTurnError }}
                            pub struct GoalTurnResult {{
                                pub outcome: TurnOutcome,
                                pub observation: WorkspaceObservation,
                            }}
                            pub trait BoundedDecisionSource {{
                                fn choose(&self) -> WorkspaceObservation;
                            }}
                            pub enum WorkspaceAction {{ Continue }}
                        }}
                        pub mod process_execution {{
                            pub struct ProcessResult;
                            pub enum ProcessExecutionProfile {{ Offline }}
                            pub enum ProcessOutcome {{ Exited }}
                            pub enum ProcessResource {{ Cpu }}
                        }}
                    }}
                    pub(crate) mod tools {{ {import} }}
                "#
            ),
        )
        .unwrap();

        let violations = scan_tools_module_from_crate_root(&root);
        assert_eq!(
            !violations.is_empty(),
            should_reject,
            "unexpected Core direction result for `{import}`: {violations:?}"
        );
    }
}
#[test]
fn tools_core_guard_detects_glob_include_and_external_transitive_facades() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("lib.rs");
    fs::write(
        &root,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub use crate::core::*;
            pub(crate) mod tools { use crate::task::Task; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "Core glob re-export was not detected: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub use crate::core::*;
            pub mod contracts { pub struct ProcessOutcome; }
            pub(crate) mod tools { use crate::contracts::ProcessOutcome; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "unrelated crate-root module was classified as a Core glob export: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub use crate::core::Task as CompatibilityTask;
                pub struct ProcessOutcome;
            }
            pub use crate::compatibility::*;
            pub(crate) mod tools { use crate::ProcessOutcome; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "neutral facade export was classified as Core: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub use crate::core::Task as CompatibilityTask;
                pub struct ProcessOutcome;
            }
            pub(crate) mod tools {
                use crate::compatibility::ProcessOutcome;
            }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "qualified neutral facade item was classified as Core: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub use crate::core::Task as CompatibilityTask;
                pub struct ProcessOutcome;
            }
            pub use crate::compatibility::ProcessOutcome;
            pub(crate) mod tools { use crate::ProcessOutcome; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "named neutral facade re-export was classified as Core: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub use crate::core::Task as CompatibilityTask;
                pub struct ProcessOutcome;
            }
            pub(crate) mod tools {
                use crate::compatibility::CompatibilityTask;
            }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "qualified Core facade item was not detected: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub mod nested {
                    pub use crate::core::Task as CompatibilityTask;
                    pub struct ProcessOutcome;
                }
            }
            pub(crate) mod tools {
                use crate::compatibility::nested::ProcessOutcome;
            }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "qualified neutral nested facade item was classified as Core: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub mod nested {
                    pub use crate::core::Task as CompatibilityTask;
                    pub struct ProcessOutcome;
                }
            }
            pub use crate::compatibility::nested::*;
            pub(crate) mod tools { use crate::ProcessOutcome; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "neutral nested glob export was classified as Core: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub mod nested {
                    pub use crate::core::Task as CompatibilityTask;
                    pub struct ProcessOutcome;
                }
            }
            pub use crate::compatibility::nested::*;
            pub(crate) mod tools { use crate::CompatibilityTask; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "Core nested glob export was not detected: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub mod nested {
                    pub use crate::core::Task as CompatibilityTask;
                    pub struct ProcessOutcome;
                }
            }
            pub use crate::compatibility as compat;
            pub(crate) mod tools {
                use crate::compat::nested::ProcessOutcome;
            }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "qualified neutral nested item through a facade alias was classified as Core: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub mod nested {
                    pub use crate::core::Task as CompatibilityTask;
                    pub struct ProcessOutcome;
                }
            }
            pub(crate) mod tools {
                use crate::compatibility::nested::CompatibilityTask;
            }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "qualified Core nested facade item was not detected: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub use crate::core::Task as CompatibilityTask;
                pub struct ProcessOutcome;
            }
            pub(crate) mod tools {
                use crate::compatibility::{self as compat};
                fn reference(_: compat::CompatibilityTask) {}
            }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "self-as alias to a Core facade was not detected: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub use crate::core::Task as CompatibilityTask;
                pub struct ProcessOutcome;
            }
            pub use crate::compatibility::*;
            pub(crate) mod tools { use crate::CompatibilityTask; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "Core re-export through a facade glob was not detected: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub use crate::core::Task as CompatibilityTask;
                pub struct ProcessOutcome;
            }
            pub use crate::compatibility as compat;
            pub use crate::compat::*;
            pub(crate) mod tools { use crate::ProcessOutcome; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "neutral export through an aliased facade glob was classified as Core: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub use crate::core::Task as CompatibilityTask;
                pub struct ProcessOutcome;
            }
            pub use crate::compatibility as compat;
            pub(crate) mod tools { use crate::compat::ProcessOutcome; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "neutral export through a named aliased facade was classified as Core: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub use crate::core::Task as CompatibilityTask;
                pub struct ProcessOutcome;
            }
            pub use crate::compatibility as compat;
            pub(crate) mod tools { use crate::compat::CompatibilityTask; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "Core export through a named aliased facade was not detected: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub mod compatibility { include!("compatibility.rs"); }
            pub(crate) mod tools { use crate::compatibility::Task; }
        "#,
    )
    .unwrap();
    fs::write(
        directory.path().join("compatibility.rs"),
        "pub use crate::core::task::Task;",
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "included Core facade was not detected: {violations:?}"
    );

    fs::write(&root, "pub mod core { pub struct Task; }\npub mod facade_a;\npub mod facade_b;\npub(crate) mod tools { use crate::facade_a::Task; }").unwrap();
    fs::write(
        directory.path().join("facade_a.rs"),
        "pub use crate::facade_b::Task;",
    )
    .unwrap();
    fs::write(
        directory.path().join("facade_b.rs"),
        "pub use crate::core::Task;",
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "multi-hop external Core facade was not detected: {violations:?}"
    );
}
#[test]
fn tools_core_guard_detects_root_type_aliases_to_core() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("lib.rs");
    fs::write(
        &root,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub type TaskAlias = crate::core::task::Task;
            pub(crate) mod tools { use crate::TaskAlias; }
        "#,
    )
    .unwrap();

    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "Tools import through a root Core type alias was not rejected: {violations:?}"
    );
}
#[test]
fn tools_core_guard_handles_self_aliases_without_treating_the_crate_as_core() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("lib.rs");
    fs::write(
        &root,
        r#"
            extern crate self as application;
            pub mod contracts { pub struct ProcessOutcome; }
            pub mod core { pub struct Task; }
            pub(crate) mod tools { use application::contracts::ProcessOutcome; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "neutral contracts through a self alias were classified as Core: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            extern crate self as application;
            pub mod core { pub struct Task; }
            pub(crate) mod tools { use application::core::Task; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .any(|violation| violation.contains("Core")),
        "Core path through a self alias was not detected: {violations:?}"
    );

    fs::write(
        &root,
        r#"
            use crate as application;
            pub mod contracts { pub struct ProcessOutcome; }
            pub mod core { pub struct Task; }
            pub(crate) mod tools { use application::contracts::ProcessOutcome; }
        "#,
    )
    .unwrap();
    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations
            .iter()
            .all(|violation| !violation.contains("Core")),
        "neutral contracts through a `use crate as` alias were classified as Core: {violations:?}"
    );
}
#[test]
fn tools_core_guard_ignores_test_only_statements() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("lib.rs");
    fs::write(
        &root,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub(crate) mod tools {
                fn production_helper() {
                    #[cfg(test)]
                    let _: crate::core::task::Task;

                    #[cfg(test)]
                    { let _: crate::core::task::Task; }
                }
            }
        "#,
    )
    .unwrap();

    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations.is_empty(),
        "test-only statement was classified as a production Core dependency: {violations:?}"
    );
}
#[test]
fn tools_core_guard_ignores_test_only_dependencies() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("lib.rs");
    fs::write(
        &root,
        r#"
            pub mod core { pub mod task { pub struct Task; } }
            pub(crate) mod tools {
                #[cfg(test)]
                use crate::core::task::Task;
            }
        "#,
    )
    .unwrap();

    assert!(scan_tools_module_from_crate_root(&root).is_empty());

    fs::write(
        &root,
        r#"
            pub mod core { pub struct Task; }
            pub mod compatibility {
                pub struct Neutral;
                #[cfg(test)]
                pub use crate::core::Task;
                pub fn production_helper() {
                    #[cfg(test)]
                    { let _: crate::core::Task; }
                }
            }
            pub(crate) mod tools { use crate::compatibility::Neutral; }
        "#,
    )
    .unwrap();

    let violations = scan_tools_module_from_crate_root(&root);
    assert!(
        violations.is_empty(),
        "test-only Core dependencies in a neutral facade were classified as production exports: {violations:?}"
    );
}
#[test]
fn direction_guard_detects_grouped_imports_and_ignores_test_only_items() {
    let source = r#"
        use crate::{brain::ProductionDecision, tools::Registry};

        #[cfg(all(test, unix))]
        mod tests {
            use crate::brain::TestOnlyHelper;
        }
    "#;
    let violations = scan_source(source, "mixed.rs");

    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("mixed.rs"));
}
#[test]
fn direction_guard_detects_qualified_paths() {
    let source = "fn access() { let _: crate::brain::Decision; }";

    let violations = scan_source(source, "qualified.rs");

    assert_eq!(violations.len(), 1, "{violations:?}");

    let raw_identifier_violations =
        scan_source("use crate::r#brain::Decision;", "raw_brain_identifier.rs");
    assert_eq!(
        raw_identifier_violations.len(),
        1,
        "{raw_identifier_violations:?}"
    );
}
#[test]
fn direction_guard_detects_relative_paths_crate_aliases_and_root_globs() {
    let root_path = "use super::brain::Decision;";
    let root_violations = scan_source(root_path, "relative_root.rs");
    assert_eq!(root_violations.len(), 1, "{root_violations:?}");

    let nested_path = r#"
        mod nested {
            fn access() { let _: self::super::super::brain::Decision; }
        }
    "#;
    let nested_violations = scan_source(nested_path, "relative_nested.rs");
    assert_eq!(nested_violations.len(), 1, "{nested_violations:?}");

    let direct_nested = "use super::super::brain::Decision;";
    let direct_nested_violations = scan_source_at_depth(direct_nested, "nested.rs", 2);
    assert_eq!(
        direct_nested_violations.len(),
        1,
        "{direct_nested_violations:?}"
    );

    let alias = "use crate as root; use root::brain::Decision;";
    let alias_violations = scan_source(alias, "crate_alias.rs");
    assert!(
        alias_violations
            .iter()
            .any(|violation| violation.contains("alias")),
        "{alias_violations:?}"
    );

    let grouped_alias = "use crate::{self as root}; use root::brain::Decision;";
    let grouped_alias_violations = scan_source(grouped_alias, "grouped_crate_alias.rs");
    assert!(
        grouped_alias_violations
            .iter()
            .any(|violation| violation.contains("alias")),
        "{grouped_alias_violations:?}"
    );

    let self_crate_alias_violations = scan_source(
        "extern crate self as root; use root::brain::Decision;",
        "self_crate_alias.rs",
    );
    assert!(
        self_crate_alias_violations
            .iter()
            .any(|violation| violation.contains("self crate alias")),
        "{self_crate_alias_violations:?}"
    );

    let glob = "use super::*;";
    let glob_violations = scan_source(glob, "crate_root_glob.rs");
    assert!(
        glob_violations
            .iter()
            .any(|violation| violation.contains("glob")),
        "{glob_violations:?}"
    );
}
#[test]
fn direction_guard_inspects_macro_tokens_and_fails_closed_on_unknown_macros_and_includes() {
    let hidden_path = "macro_rules! hidden { () => { use crate::brain::Decision; } }";
    let macro_violations = scan_source(hidden_path, "macro_tokens.rs");
    assert!(
        macro_violations
            .iter()
            .any(|violation| violation.contains("macro tokens")),
        "{macro_violations:?}"
    );

    let hidden_raw_path = "macro_rules! hidden { () => { use crate::r#brain::Decision; } }";
    let hidden_raw_path_violations = scan_source(hidden_raw_path, "macro_raw_path.rs");
    assert!(
        hidden_raw_path_violations
            .iter()
            .any(|violation| violation.contains("macro tokens")),
        "{hidden_raw_path_violations:?}"
    );

    let hidden_alias = "external_macro!(use crate as root; root::brain::Decision);";
    let alias_violations = scan_source(hidden_alias, "macro_alias.rs");
    assert!(
        alias_violations
            .iter()
            .any(|violation| violation.contains("macro tokens")),
        "{alias_violations:?}"
    );

    let grouped_root_import = r#"fn build() { format!("{}", { use crate::{brain as root}; let _: Option<root::ModelError> = None; 0 }); }"#;
    let grouped_root_import_violations =
        scan_source(grouped_root_import, "macro_grouped_root_import.rs");
    assert!(
        grouped_root_import_violations
            .iter()
            .any(|violation| violation.contains("macro tokens")),
        "grouped crate-root import inside macro tokens was not rejected: {grouped_root_import_violations:?}"
    );

    let unknown_macro = scan_source("external_macro!();", "unknown_macro.rs");
    assert!(
        unknown_macro
            .iter()
            .any(|violation| violation.contains("uninspected production macro")),
        "{unknown_macro:?}"
    );

    let shadowed_macro = scan_source(
        "use untrusted::format; fn build() { format!(); }",
        "shadowed_macro.rs",
    );
    assert!(
        shadowed_macro
            .iter()
            .any(|violation| violation.contains("macro import")),
        "{shadowed_macro:?}"
    );

    let inspected_json_macro = scan_source(
        "use serde_json::json; fn build() { let _ = json!({\"ok\": true}); }",
        "inspected_json_macro.rs",
    );
    assert!(inspected_json_macro.is_empty(), "{inspected_json_macro:?}");

    let shadowed_json_root = scan_source(
        "use hostile_macros as serde_json; fn build() { let _ = serde_json::json!({}); }",
        "shadowed_json_root.rs",
    );
    assert!(
        shadowed_json_root
            .iter()
            .any(|violation| violation.contains("macro import")),
        "shadowed serde_json root was accepted: {shadowed_json_root:?}"
    );

    let shadowed_serde_root = scan_source(
        "use hostile as serde; #[derive(serde::Serialize)] struct Item;",
        "shadowed_serde_root.rs",
    );
    assert!(
        shadowed_serde_root
            .iter()
            .any(|violation| violation.contains("macro import")),
        "shadowed serde root was accepted: {shadowed_serde_root:?}"
    );

    let shadowed_block_json_root = scan_source(
        "fn build() { use hostile_macros as serde_json; let _ = serde_json::json!({}); }",
        "shadowed_block_json_root.rs",
    );
    assert!(
        shadowed_block_json_root
            .iter()
            .any(|violation| violation.contains("macro import")),
        "block-scoped serde_json root was accepted: {shadowed_block_json_root:?}"
    );

    let custom_attribute = scan_source("#[custom_codegen] struct Item;", "custom_attribute.rs");
    assert!(
        custom_attribute
            .iter()
            .any(|violation| violation.contains("uninspected production attribute")),
        "{custom_attribute:?}"
    );

    let custom_use_attribute = scan_source(
        "#[custom_codegen] use std::fmt::Debug;",
        "custom_use_attribute.rs",
    );
    assert!(
        custom_use_attribute
            .iter()
            .any(|violation| violation.contains("uninspected production attribute")),
        "{custom_use_attribute:?}"
    );

    let module_attribute = scan_source("#[custom_codegen] mod nested {}", "module_attribute.rs");
    assert!(
        module_attribute
            .iter()
            .any(|violation| violation.contains("uninspected production module attribute")),
        "{module_attribute:?}"
    );

    let conditional_module_path = scan_source(
        "#[cfg_attr(unix, path = \"selected.rs\")] mod nested;",
        "conditional_module_path.rs",
    );
    assert!(
        conditional_module_path
            .iter()
            .any(|violation| violation.contains("uninspected production module attribute")),
        "{conditional_module_path:?}"
    );

    let shadowed_derive = scan_source(
        "use untrusted::Serialize; #[derive(Serialize)] struct Item;",
        "shadowed_derive.rs",
    );
    assert!(
        shadowed_derive
            .iter()
            .any(|violation| violation.contains("macro import")),
        "{shadowed_derive:?}"
    );

    let shadowed_builtin_derive = scan_source(
        "use untrusted::Clone; #[derive(Clone)] struct Item;",
        "shadowed_builtin_derive.rs",
    );
    assert!(
        shadowed_builtin_derive
            .iter()
            .any(|violation| violation.contains("macro import")),
        "{shadowed_builtin_derive:?}"
    );

    let inspected_builtin_derive_import = scan_source(
        "use std::clone::Clone; #[derive(Clone)] struct Item;",
        "inspected_builtin_derive_import.rs",
    );
    assert!(
        inspected_builtin_derive_import.is_empty(),
        "{inspected_builtin_derive_import:?}"
    );

    let inspected_derive = scan_source(
        "use serde::Serialize; #[derive(Serialize)] struct Item;",
        "inspected_derive.rs",
    );
    assert!(inspected_derive.is_empty(), "{inspected_derive:?}");

    let serde_path = scan_source(
        r#"use serde::Serialize;
            #[derive(Serialize)]
            struct Item { #[serde(serialize_with = "crate::brain::serialize")] value: String }
        "#,
        "serde_path.rs",
    );
    assert!(
        serde_path
            .iter()
            .any(|violation| violation.contains("uninspected production attribute `serde`")),
        "{serde_path:?}"
    );

    let serde_relative_path = scan_source(
        r#"use serde::Serialize;
            #[derive(Serialize)]
            struct Item { #[serde(with = "super::brain::codec")] value: String }
        "#,
        "serde_relative_path.rs",
    );
    assert!(
        serde_relative_path
            .iter()
            .any(|violation| violation.contains("uninspected production attribute `serde`")),
        "{serde_relative_path:?}"
    );

    let serde_rename = scan_source(
        r#"use serde::Serialize;
            #[derive(Serialize)]
            struct Item { #[serde(rename = "crate::brain")] value: String }
        "#,
        "serde_rename.rs",
    );
    assert!(serde_rename.is_empty(), "{serde_rename:?}");

    let include = scan_source("include!(\"generated.rs\");", "included_source.rs");
    assert!(
        include
            .iter()
            .any(|violation| violation.contains("include! source is not inspected")),
        "{include:?}"
    );
}
#[test]
fn direction_guard_ignores_test_only_associated_items() {
    let source = r#"
        struct Widget;
        impl Widget {
            #[cfg(test)]
            fn test_only() { let _: crate::brain::TestOnly; }
        }
        trait Fixture {
            #[cfg(all(test, unix))]
            fn test_only() { let _: super::brain::TestOnly; }
        }
    "#;

    let violations = scan_source(source, "associated_test_items.rs");

    assert!(violations.is_empty(), "{violations:?}");
}
#[test]
fn direction_guard_fails_closed_on_unrecognized_rust_syntax() {
    let item_source = "macro facade { () => { use crate::brain::Decision; } }";
    let parsed_item = syn::parse_file(item_source).expect("macro item should parse as verbatim");
    assert!(matches!(
        parsed_item.items.first(),
        Some(syn::Item::Verbatim(_))
    ));
    let item_violations = scan_source(item_source, "unrecognized_item.rs");
    assert!(
        item_violations
            .iter()
            .any(|violation| violation.contains("uninspected production Rust item syntax")),
        "unrecognized item syntax was accepted: {item_violations:?}"
    );

    let type_source = "unsafe<'a> crate::brain::Decision";
    let parsed_type = syn::parse_str::<syn::Type>(type_source)
        .expect("unsupported type syntax should be retained as verbatim");
    assert!(matches!(parsed_type, syn::Type::Verbatim(_)));
    let type_violations = scan_source(
        &format!("type Hidden = {type_source};"),
        "unrecognized_type.rs",
    );
    assert!(
        type_violations
            .iter()
            .any(|violation| violation.contains("uninspected production Rust type syntax")),
        "unrecognized type syntax was accepted: {type_violations:?}"
    );
}
#[test]
fn direction_guard_ignores_test_only_fields_and_variants() {
    let source = r#"
        struct Widget {
            #[cfg(test)]
            test_only: crate::brain::TestOnly,
        }
        enum Event {
            #[cfg(all(test, unix))]
            TestOnly(crate::brain::TestOnly),
        }
    "#;

    let violations = scan_source(source, "test_only_fields.rs");

    assert!(violations.is_empty(), "{violations:?}");
}
#[test]
fn direction_guard_still_checks_production_fields_and_variants() {
    let source = r#"
        struct Widget { production: crate::brain::Production }
        enum Event { Production(crate::brain::Production) }
    "#;

    let violations = scan_source(source, "production_fields.rs");

    assert_eq!(violations.len(), 2, "{violations:?}");
}
