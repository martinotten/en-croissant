//! Shared fixture for tests outside the `db` module.

use std::{path::Path, sync::Arc};

use crate::AppState;

/// A file-based reference database containing one game (`1. e4 e5 1/2-1/2`),
/// created through the same import path the app uses. Sets the AIX extension
/// path on the state's service so position queries can run when the extension
/// is loadable on this host.
pub(crate) async fn reference_db(state: &AppState, path: &Path) {
    let extension = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|root| root.join("aixchess.duckdb_extension"));
    if let Some(extension) = extension {
        state.db.set_aixchess_extension_path(extension);
    }
    let directory = tempfile::tempdir().unwrap();
    let pgn = directory.path().join("reference.pgn");
    std::fs::write(
        &pgn,
        "[Event \"Test\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1/2-1/2\"]\n\n1. e4 e5 1/2-1/2",
    )
    .unwrap();
    // Import without the extension configured; only the position query needs it.
    let importer = ec_db::DbService::default();
    importer
        .convert_pgn(
            vec![pgn],
            path.to_path_buf(),
            None,
            "Test".to_string(),
            None,
            Arc::new(ec_db::NoopProgressSink),
            ec_db::CancelToken::new(),
        )
        .await
        .unwrap();
}
