use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn scan(path: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sighthound"))
        .arg(path)
        .args(args)
        .args(["--output-format", "json", "--error-on-findings"])
        .env("RUST_LOG", "warn")
        .output()
        .unwrap()
}

fn rule_lines(output: &Output, id: &str) -> Vec<u64> {
    let mut lines: Vec<_> = serde_json::from_slice::<Vec<Value>>(&output.stdout)
        .unwrap()
        .iter()
        .filter(|finding| finding["rule_id"] == id)
        .map(|finding| finding["line"].as_u64().unwrap())
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn inline_suppressions_control_output_and_exit_status() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("app.py");
    fs::write(
        &app,
        concat!(
            "app.run(debug=True) # sighthound: ignore[python-debug-001]\n",
            "# sighthound: ignore[python-debug-002, python-debug-001]\n",
            "app.run(debug=True)\n",
            "app.run(debug=True) # sighthound: ignore[python-debug-001..python-debug-002]\n",
            "app.run(debug=True) # sighthound: ignore[*]\n",
        ),
    )
    .unwrap();
    let args = ["python", "--simple-analysis"];
    let output = scan(&app, &args);
    assert!(output.status.success(), "{:?}", output);
    assert!(serde_json::from_slice::<Vec<Value>>(&output.stdout).unwrap().is_empty());

    fs::write(
        &app,
        concat!(
            "app.run(debug=True, label='# sighthound: ignore[*]')\n",
            "app.run(debug=True) # sighthound: ignore[python-debug-002..python-debug-001]\n",
            "print('not a standalone comment') # sighthound: ignore[*]\n",
            "app.run(debug=True)\n",
            "# sighthound: ignore[*]\n\n",
            "app.run(debug=True)\n",
        ),
    )
    .unwrap();
    let output = scan(&app, &args);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(rule_lines(&output, "python-debug-001"), vec![1, 2, 4, 7]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("app.py:2: malformed sighthound suppression"), "{stderr}");
}

#[test]
fn taint_suppression_applies_at_the_sink() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("app.py");
    fs::write(
        &app,
        concat!(
            "query = input() # sighthound: ignore[*]\n",
            "cursor.execute(query)\n",
            "cursor.execute(query) # sighthound: ignore[python-sql-taint-001]\n",
        ),
    )
    .unwrap();
    let output = scan(&app, &["python", "--taint-analysis"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(rule_lines(&output, "python-sql-taint-001"), vec![2]);
}

#[test]
fn suppressing_one_rule_preserves_another_rule_of_the_same_type() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("app.py");
    let rules = dir.path().join("rules.ron");
    fs::write(&app, "observe() # sighthound: ignore[example-001]\n").unwrap();
    fs::write(
        &rules,
        r#"(rules: [
            (id: Some("example-001"), pattern: Some("observe"), finding_type: Some("Example")),
            (id: Some("example-002"), pattern: Some("observe"), finding_type: Some("Example")),
        ])"#,
    )
    .unwrap();
    let output =
        scan(&app, &["python", rules.to_str().unwrap(), "--use-file-rules", "--simple-analysis"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(rule_lines(&output, "example-001").is_empty());
    assert_eq!(rule_lines(&output, "example-002"), vec![1]);
}

#[cfg(feature = "sql")]
#[test]
fn sql_directives_do_not_create_comment_findings() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("example.sql");
    fs::write(&script, "-- sighthound: ignore[sql-injection-002]\nSELECT 'a' || 'b';\n").unwrap();
    let output = scan(&script, &["sql", "--simple-analysis"]);
    assert!(output.status.success(), "{:?}", output);

    fs::write(&script, "-- sighthound: ignore[another-rule]\nSELECT 'a' || 'b';\n").unwrap();
    let output = scan(&script, &["sql", "--simple-analysis"]);
    assert_eq!(rule_lines(&output, "sql-injection-002"), vec![2]);
    assert!(rule_lines(&output, "sql-comment-001").is_empty());
}
