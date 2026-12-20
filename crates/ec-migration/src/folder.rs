//! Manual folder import for users who missed the Tauri exporter release.
//!
//! A chosen Tauri app-data folder can yield the engine list
//! (`engines/engines.json`) and DuckDB files under `db/` and `puzzles/`.
//! `localStorage` / `sessionStorage` live inside the WebView's internal
//! database and cannot be read here, so preferences, keybindings, recent files
//! and custom directories are reported as unavailable from disk and must be
//! re-exported or configured in GPUI.

use std::fs;
use std::path::Path;

use crate::engines::plan_engines_json;
use crate::error::MigrationError;
use crate::plan::ImportPlan;
use crate::report::{ImportReport, SkipReason};

const DATABASE_EXTENSIONS: &[&str] = &["duckdb", "db3"];

fn scan_database_files(dir: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                DATABASE_EXTENSIONS
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(extension))
            })
        {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Plans an import from a user-selected Tauri app-data folder.
///
/// Unreadable WebView storage (`localStorage`/`sessionStorage`) is reported as
/// skipped with an explanation; files that can be read directly are imported
/// into the plan with the same validation and reporting as snapshot imports.
pub fn plan_tauri_app_data_dir(dir: &Path) -> Result<ImportPlan, MigrationError> {
    let metadata = fs::metadata(dir)?;
    if !metadata.is_dir() {
        return Err(MigrationError::Profile(format!(
            "Tauri app-data folder is not a directory: {}",
            dir.display()
        )));
    }

    let mut plan = ImportPlan::default();
    let mut report = ImportReport::default();

    report.push_skipped(
        "localStorage",
        SkipReason::UnavailableOffline(
            "browser localStorage (preferences and keybinds) cannot be read from the Tauri app-data folder; export a snapshot from Tauri or set these in GPUI"
                .into(),
        ),
    );
    report.push_skipped(
        "sessionStorage",
        SkipReason::UnavailableOffline(
            "browser sessionStorage (open tabs) cannot be read from the Tauri app-data folder; export a snapshot with the session option from Tauri"
                .into(),
        ),
    );
    report.push_skipped(
        "trees",
        SkipReason::UnavailableOffline(
            "unsaved tree sessions live in browser sessionStorage and cannot be recovered from disk".into(),
        ),
    );

    let engines_path = dir.join("engines").join("engines.json");
    if engines_path.is_file() {
        match fs::read_to_string(&engines_path) {
            Ok(raw) => {
                plan.engines = plan_engines_json(&raw, "engines/engines.json", &mut report);
            }
            Err(error) => report.push_skipped(
                "engines/engines.json",
                SkipReason::InvalidValue(format!("failed to read file: {error}")),
            ),
        }
    } else {
        report.push_skipped(
            "engines/engines.json",
            SkipReason::MissingPath(engines_path),
        );
    }

    let puzzles_dir = dir.join("puzzles");
    let puzzle_files = scan_database_files(&puzzles_dir)?;
    if puzzles_dir.is_dir() {
        for (index, path) in puzzle_files.iter().enumerate() {
            report.push_imported(
                format!("puzzles[{index}]"),
                format!("puzzles.databases += {}", path.display()),
            );
        }
        if !puzzle_files.is_empty() {
            plan.puzzles.databases = Some(puzzle_files);
        }
    } else {
        report.push_skipped("puzzles", SkipReason::MissingDirectory(puzzles_dir.clone()));
    }

    let db_dir = dir.join("db");
    let database_files = scan_database_files(&db_dir)?;
    if db_dir.is_dir() {
        for (index, path) in database_files.iter().enumerate() {
            report.push_imported(
                format!("db[{index}]"),
                format!("databases.opened += {}", path.display()),
            );
        }
        plan.databases.opened = database_files;
    } else {
        report.push_skipped("db", SkipReason::MissingDirectory(db_dir.clone()));
    }

    plan.report = report;
    Ok(plan)
}
