use std::{path::PathBuf, sync::Arc};

use governor::{Quota, RateLimiter};
use log::{info, warn};
use nonzero_ext::*;
use tauri_specta::Event;
use tokio::sync::Mutex;
use vampirc_uci::{parse_one, UciMessage};

use crate::{
    engine::{parse_fen_and_apply_moves, BaseEngine, EngineLog, GoMode},
    error::Error,
    AppState,
};

use super::{
    process::EngineProcess,
    types::{BestMoves, BestMovesPayload, EngineConfig, EngineOptions},
    uci::parse_uci_attrs,
};

#[tauri::command]
#[specta::specta]
pub async fn kill_engines(tab: String, state: tauri::State<'_, AppState>) -> Result<(), Error> {
    let keys: Vec<_> = state
        .engine_processes
        .iter()
        .map(|x| x.key().clone())
        .collect();
    for key in keys.clone() {
        if key.0.starts_with(&tab) {
            {
                let process = state.engine_processes.get_mut(&key).unwrap();
                let mut process = process.lock().await;
                process.kill().await?;
            }
            state.engine_processes.remove(&key);
        }
    }
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn kill_engine(
    engine: String,
    tab: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    let key = (tab, engine);
    if let Some(process) = state.engine_processes.get(&key) {
        let mut process = process.lock().await;
        process.kill().await?;
    }
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn stop_engine(
    engine: String,
    tab: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    let key = (tab, engine);
    if let Some(process) = state.engine_processes.get(&key) {
        let mut process = process.lock().await;
        process.stop().await?;
    }
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn get_engine_logs(
    engine: String,
    tab: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<EngineLog>, Error> {
    let key = (tab, engine);
    if let Some(process) = state.engine_processes.get(&key) {
        let process = process.lock().await;
        Ok(process.base.get_logs())
    } else {
        Ok(Vec::new())
    }
}

#[tauri::command]
#[specta::specta]
#[allow(
    clippy::too_many_arguments,
    reason = "a tauri command takes one argument per wire field, plus the injected app and state"
)]
pub async fn get_best_moves<R: tauri::Runtime>(
    id: String,
    engine: String,
    tab: String,
    go_mode: GoMode,
    options: EngineOptions,
    search_id: u32,
    app: tauri::AppHandle<R>,
    state: tauri::State<'_, AppState>,
) -> Result<Option<(f32, Vec<BestMoves>)>, Error> {
    let path = PathBuf::from(&engine);

    let key = (tab.clone(), id.clone());

    let setup_validation = parse_fen_and_apply_moves(&options.fen, &options.moves);
    if let Err(e) = setup_validation {
        warn!("Invalid position for engine: {:?}", e);
        if let Some(process) = state.engine_processes.get(&key) {
            process.lock().await.stop().await?;
        }
        return Ok(None);
    }

    if state.engine_processes.contains_key(&key) {
        {
            let process = state.engine_processes.get_mut(&key).unwrap();
            let mut process = process.lock().await;
            if options == process.options && go_mode == process.go_mode && process.running {
                // the client bumped its id for this request — adopt it, so
                // the running loop's payloads correlate with the current
                // search (R-30)
                process.search_id = search_id;
                return Ok(Some((
                    process.last_progress,
                    process.last_best_moves.clone(),
                )));
            }
            process.stop().await?;
        }
        // give time for engine to stop and process previous lines
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        {
            let process = state.engine_processes.get_mut(&key).unwrap();
            let mut process = process.lock().await;
            // the re-search belongs to the new request: the old search's
            // trailing lines, emitted until this point, carry the old id and
            // are dropped by the listener (R-30)
            process.search_id = search_id;
            process.set_options(options.clone()).await?;
            process.go(&go_mode).await?;
        }
        return Ok(None);
    }

    let (mut process, mut reader) = EngineProcess::new(path).await?;
    process.set_options(options.clone()).await?;
    process.search_id = search_id;
    process.go(&go_mode).await?;

    let process = Arc::new(Mutex::new(process));

    state.engine_processes.insert(key.clone(), process.clone());

    let lim = RateLimiter::direct(Quota::per_second(nonzero!(5u32)));

    while let Some(line) = reader.next_line().await? {
        let mut proc = process.lock().await;
        match parse_one(&line) {
            UciMessage::Info(attrs) => {
                match parse_uci_attrs(attrs, &proc.options.fen.parse()?, &proc.options.moves) {
                    Ok(best_moves) => {
                        if best_moves.score.lower_bound == Some(true)
                            || best_moves.score.upper_bound == Some(true)
                        {
                            continue;
                        }
                        let multipv = best_moves.multipv;
                        let cur_depth = best_moves.depth;
                        let cur_nodes = best_moves.nodes;
                        if multipv as usize == proc.best_moves.len() + 1 {
                            proc.best_moves.push(best_moves);
                            if multipv == proc.real_multipv {
                                if proc.best_moves.iter().all(|x| x.depth == cur_depth)
                                    && cur_depth >= proc.last_depth
                                {
                                    let progress = match proc.go_mode {
                                        GoMode::Depth(depth) => {
                                            (cur_depth as f64 / depth as f64) * 100.0
                                        }
                                        GoMode::Time(time) => {
                                            (proc.start.elapsed().as_millis() as f64 / time as f64)
                                                * 100.0
                                        }
                                        GoMode::Nodes(nodes) => {
                                            (cur_nodes as f64 / nodes as f64) * 100.0
                                        }
                                        GoMode::PlayersTime(_) => 99.99,
                                        GoMode::Infinite => 99.99,
                                    };
                                    proc.last_depth = cur_depth;
                                    proc.last_best_moves = proc.best_moves.clone();
                                    proc.last_progress = progress as f32;
                                    if lim.check().is_ok() {
                                        BestMovesPayload {
                                            best_lines: proc.best_moves.clone(),
                                            engine: id.clone(),
                                            tab: tab.clone(),
                                            fen: proc.options.fen.clone(),
                                            moves: proc.options.moves.clone(),
                                            progress,
                                            search_id: proc.search_id,
                                        }
                                        .emit(&app)?;
                                    }
                                }
                                proc.best_moves.clear();
                            }
                        }
                    }
                    Err(e) => match e {
                        Error::NoMovesFound => {}
                        _ => {
                            warn!("Failed to parse info line: {}, error: {:?}", line, e);
                        }
                    },
                }
            }
            UciMessage::BestMove { .. } => {
                BestMovesPayload {
                    best_lines: proc.last_best_moves.clone(),
                    engine: id.clone(),
                    tab: tab.clone(),
                    fen: proc.options.fen.clone(),
                    moves: proc.options.moves.clone(),
                    progress: 100.0,
                    search_id: proc.search_id,
                }
                .emit(&app)?;
                proc.last_progress = 100.0;
                proc.running = false;
            }
            _ => {}
        }
        proc.base.log_engine(&line);
    }
    info!("Engine process finished: tab: {}, engine: {}", tab, engine);
    state.engine_processes.remove(&key);
    Ok(None)
}

#[tauri::command]
#[specta::specta]
pub async fn get_engine_config(path: PathBuf) -> Result<EngineConfig, Error> {
    let mut base = BaseEngine::spawn(path).await?;

    base.send("uci").await?;

    let mut config = EngineConfig::default();

    let reader = base.reader_mut().ok_or(Error::EngineDisconnected)?;
    while let Some(line) = reader.next_line().await? {
        if let UciMessage::Id {
            name: Some(name),
            author: _,
        } = parse_one(&line)
        {
            config.name = name;
        }
        if let UciMessage::Option(opt) = parse_one(&line) {
            config.options.push(opt);
        }
        if let UciMessage::UciOk = parse_one(&line) {
            break;
        }
    }
    println!("{:?}", config);
    base.quit().await?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use tauri::{Listener, Manager};

    use super::*;
    use crate::{
        chess::testutil::{
            analysis_engine_script, config_engine_script, mock_app, search_engine_script,
        },
        engine::{EngineOption, PlayersTime},
        game::engine_log_containing,
    };

    const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

    fn options(fen: &str, moves: &[&str]) -> EngineOptions {
        EngineOptions {
            fen: fen.to_string(),
            moves: moves.iter().map(|m| m.to_string()).collect(),
            extra_options: Vec::new(),
        }
    }

    /// A freshly spawned `get_best_moves` only returns once the engine's
    /// stdout reaches EOF. If anything still holds the pipe's write end
    /// (e.g. a child of a concurrently spawning test that inherited it),
    /// the read loop would park forever — fail fast with a message instead.
    async fn within_eof_deadline<T>(fut: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(10), fut)
            .await
            .expect("get_best_moves did not see the engine's stdout EOF within 10s")
    }

    /// Captures the raw emitted `BestMovesPayload` JSON — the payload types
    /// are serialize-only (the engine's `Score` has no Deserialize), so the
    /// typed listener is unavailable.
    fn capture_best_moves_payloads(
        app: &tauri::App<tauri::test::MockRuntime>,
        sink: Arc<StdMutex<Vec<serde_json::Value>>>,
    ) {
        app.listen("best-moves-payload", move |event| {
            let payload: serde_json::Value = serde_json::from_str(event.payload()).unwrap();
            sink.lock().unwrap().push(payload);
        });
    }

    /// Polls the captured payloads every 50 ms until `pred` holds; false when
    /// the 2 s budget runs out. A plain fn — inside `#[tokio::test]` the
    /// macro's wrapper blocks would push the loop past the nesting lint.
    async fn wait_for_payloads(
        captured: &Arc<StdMutex<Vec<serde_json::Value>>>,
        pred: impl Fn(&[serde_json::Value]) -> bool,
    ) -> bool {
        for _ in 0..40 {
            let matched = {
                let payloads = captured.lock().unwrap();
                pred(&payloads)
            };
            if matched {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn get_best_moves_spawns_reads_the_search_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = search_engine_script(dir.path());
        let app = mock_app();
        let state = app.state::<crate::AppState>();

        // MultiPV=2 makes real_multipv 2: multipv-1 lines then accumulate
        // the batch instead of completing it, which exercises the loop's
        // inner skip, and each pair's second line is what completes the
        // batches the emit rate limiter counts. (Without the option
        // real_multipv is 1 and every passing line completes immediately,
        // so the skip path never runs.)
        let result = within_eof_deadline(get_best_moves(
            "eng".to_string(),
            script.to_str().unwrap().to_string(),
            "tab".to_string(),
            GoMode::Depth(1),
            EngineOptions {
                extra_options: vec![EngineOption {
                    name: "MultiPV".to_string(),
                    value: "2".to_string(),
                }],
                ..options(START_FEN, &[])
            },
            1,
            app.handle().clone(),
            state.clone(),
        ))
        .await
        .unwrap();

        // the search ran to EOF (bestmove + engine exit): no cached result
        assert!(result.is_none());
        assert!(state.engine_processes.is_empty());
        let log = engine_log_containing(&log, "go depth 1").await;
        assert!(log.contains(&format!("position fen {START_FEN}")));
    }

    /// Every emitted payload carries the search id the command was called
    /// with (R-30): the frontend correlates lines by it instead of by
    /// fen+moves.
    #[cfg(unix)]
    #[tokio::test]
    async fn best_moves_payloads_echo_the_search_id() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = search_engine_script(dir.path());
        let app = mock_app();
        let state = app.state::<crate::AppState>();

        let captured: Arc<StdMutex<Vec<serde_json::Value>>> = Arc::new(StdMutex::new(Vec::new()));
        capture_best_moves_payloads(&app, captured.clone());

        within_eof_deadline(get_best_moves(
            "eng".to_string(),
            script.to_str().unwrap().to_string(),
            "tab".to_string(),
            GoMode::Depth(1),
            options(START_FEN, &[]),
            7,
            app.handle().clone(),
            state.clone(),
        ))
        .await
        .unwrap();

        let payloads = captured.lock().unwrap();
        assert!(!payloads.is_empty(), "the search should emit payloads");
        assert!(
            payloads.iter().all(|payload| payload["searchId"] == 7),
            "every payload carries the search id"
        );
    }

    /// The reader loop lives in the FIRST `get_best_moves` call for a key; a
    /// later call reuses the running process (stop → sleep → re-search) and
    /// the loop keeps emitting. So the loop must echo the CURRENT request's
    /// search id, not the first call's — otherwise every payload after the
    /// first position change carries a stale id and the listener drops all
    /// lines (R-30).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_re_search_of_a_reused_process_echoes_the_new_search_id() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("burst-engine.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             while read -r cmd; do\n\
             \tcase \"$cmd\" in\n\
             \tuci) printf 'id name FakeEngine\\nuciok\\n' ;;\n\
             \tisready) printf 'readyok\\n' ;;\n\
             \tgo*)\n\
             \t\ti=1\n\
             \t\twhile [ $i -le 12 ]; do\n\
             \t\t\tprintf 'info depth %s nodes 100 nps 1000 multipv 1 score cp %s pv e2e4\\n' \"$i\" \"$i\"\n\
             \t\t\tsleep 0.02\n\
             \t\t\ti=$((i + 1))\n\
             \t\tdone\n\
             \t\tprintf 'bestmove e2e4\\n'\n\
             \t\t;;\n\
             \tesac\n\
             done\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let app = mock_app();
        let state = app.state::<crate::AppState>();

        let captured: Arc<StdMutex<Vec<serde_json::Value>>> = Arc::new(StdMutex::new(Vec::new()));
        capture_best_moves_payloads(&app, captured.clone());

        // the first search: Infinite mode against an engine that never exits,
        // so this call's reader loop stays alive for the whole test. The task
        // re-derives its `State` from the owned handle: `tauri::State` borrows
        // the manager, so the outer one cannot be moved into a 'static future.
        let engine_path = script.to_str().unwrap().to_string();
        let task_engine_path = engine_path.clone();
        let first_handle = app.handle().clone();
        let first = tokio::spawn(async move {
            let state = first_handle.state::<crate::AppState>();
            get_best_moves(
                "eng".to_string(),
                task_engine_path,
                "tab".to_string(),
                GoMode::Infinite,
                options(START_FEN, &[]),
                1,
                first_handle.clone(),
                state,
            )
            .await
        });

        // one payload of the first search lands
        assert!(
            wait_for_payloads(&captured, |ps| ps.iter().any(|p| p["searchId"] == 1)).await,
            "the first search should emit payloads"
        );

        // the second call reuses the running process: same key, new options,
        // new search id — the restart path
        let result = get_best_moves(
            "eng".to_string(),
            engine_path,
            "tab".to_string(),
            GoMode::Infinite,
            options(START_FEN, &["e2e4"]),
            2,
            app.handle().clone(),
            state.clone(),
        )
        .await
        .unwrap();
        assert!(result.is_none());

        let count_before = captured.lock().unwrap().len();
        // let the re-search's lines flow through the first call's reader loop
        assert!(
            wait_for_payloads(&captured, move |ps| ps.len() > count_before).await,
            "the re-search should emit"
        );

        let payloads = captured.lock().unwrap();
        assert!(payloads.len() > count_before, "the re-search should emit");
        assert!(
            payloads[count_before..]
                .iter()
                .all(|p| p["searchId"] == 2 && p["moves"] == serde_json::json!(["e2e4"])),
            "every payload after the re-search carries the new search id and moves"
        );
        drop(payloads);
        first.abort();
        drop(app);
        drop(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn get_best_moves_computes_progress_for_the_remaining_go_modes() {
        // Time/Nodes/PlayersTime/Infinite each drive a different progress
        // branch of the search loop; all must finish and clean up.
        for go_mode in [
            GoMode::Time(50),
            GoMode::Nodes(1000),
            GoMode::PlayersTime(PlayersTime::new(60_000, 60_000, 0, 0)),
            GoMode::Infinite,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (script, _log) = search_engine_script(dir.path());
            let app = mock_app();
            let state = app.state::<crate::AppState>();
            within_eof_deadline(get_best_moves(
                "e".to_string(),
                script.to_str().unwrap().to_string(),
                "t".to_string(),
                go_mode.clone(),
                options(START_FEN, &[]),
                1,
                app.handle().clone(),
                state.clone(),
            ))
            .await
            .unwrap();
            assert!(state.engine_processes.is_empty());
        }
    }

    #[tokio::test]
    async fn get_best_moves_rejects_an_invalid_position_without_spawning() {
        let app = mock_app();
        let result = get_best_moves(
            "e".to_string(),
            "/nonexistent/engine".to_string(),
            "t".to_string(),
            GoMode::Infinite,
            options("not-a-fen", &[]),
            1,
            app.handle().clone(),
            app.state(),
        )
        .await
        .unwrap();
        assert!(result.is_none());
        assert!(app.state::<crate::AppState>().engine_processes.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn get_best_moves_stops_a_live_process_on_an_invalid_position() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = analysis_engine_script(dir.path());
        let (process, _reader) = EngineProcess::new(script).await.unwrap();
        let app = mock_app();
        let state = app.state::<crate::AppState>();
        state.engine_processes.insert(
            ("t".to_string(), "e".to_string()),
            Arc::new(Mutex::new(process)),
        );

        get_best_moves(
            "e".to_string(),
            "unused".to_string(),
            "t".to_string(),
            GoMode::Infinite,
            options("not-a-fen", &[]),
            1,
            app.handle().clone(),
            state.clone(),
        )
        .await
        .unwrap();

        let process = state
            .engine_processes
            .get(&("t".to_string(), "e".to_string()))
            .unwrap();
        assert!(!process.lock().await.running);
        engine_log_containing(&log, "\nstop\n").await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn get_best_moves_returns_the_cached_lines_of_a_matching_running_search() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = analysis_engine_script(dir.path());
        let (mut process, _reader) = EngineProcess::new(script).await.unwrap();
        let cached = options(START_FEN, &[]);
        process.options = cached.clone();
        process.go_mode = GoMode::Depth(1);
        process.running = true;
        process.last_progress = 42.0;
        process.last_best_moves.push(BestMoves::default());
        let app = mock_app();
        let state = app.state::<crate::AppState>();
        state.engine_processes.insert(
            ("t".to_string(), "e".to_string()),
            Arc::new(Mutex::new(process)),
        );

        let result = get_best_moves(
            "e".to_string(),
            "unused".to_string(),
            "t".to_string(),
            GoMode::Depth(1),
            cached,
            1,
            app.handle().clone(),
            state.clone(),
        )
        .await
        .unwrap();

        let (progress, lines) = result.expect("a running matching search caches its lines");
        assert_eq!(progress, 42.0);
        assert_eq!(lines.len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn get_best_moves_restarts_a_process_whose_options_changed() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = analysis_engine_script(dir.path());
        let (mut process, _reader) = EngineProcess::new(script).await.unwrap();
        process.options = options(START_FEN, &[]);
        process.go_mode = GoMode::Depth(1);
        process.running = true;
        let app = mock_app();
        let state = app.state::<crate::AppState>();
        state.engine_processes.insert(
            ("t".to_string(), "e".to_string()),
            Arc::new(Mutex::new(process)),
        );

        let changed = EngineOptions {
            fen: START_FEN.to_string(),
            moves: Vec::new(),
            extra_options: vec![EngineOption {
                name: "MultiPV".to_string(),
                value: "2".to_string(),
            }],
        };
        let result = get_best_moves(
            "e".to_string(),
            "unused".to_string(),
            "t".to_string(),
            GoMode::Depth(1),
            changed.clone(),
            1,
            app.handle().clone(),
            state.clone(),
        )
        .await
        .unwrap();
        assert!(result.is_none());

        let process = state
            .engine_processes
            .get(&("t".to_string(), "e".to_string()))
            .unwrap();
        let process = process.lock().await;
        // stopped, reconfigured and searching again
        assert!(process.running);
        assert_eq!(process.options, changed);
        drop(process);
        engine_log_containing(&log, "setoption name MultiPV value 2").await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_engines_stops_every_process_of_the_tab() {
        let dir = tempfile::tempdir().unwrap();
        let app = mock_app();
        let state = app.state::<crate::AppState>();
        // one sub-directory per engine so the command logs never interleave
        let mut logs = Vec::new();
        // kill_engines removes the registry entry, which drops the
        // EngineProcess and SIGKILLs the shell; hold an extra Arc across the
        // t1 engines so each shell survives long enough to log its `quit`.
        let mut kept = Vec::new();
        for (i, (tab, engine)) in [("t1", "a"), ("t1", "b"), ("t2", "c")]
            .into_iter()
            .enumerate()
        {
            let sub = dir.path().join(format!("p{i}"));
            std::fs::create_dir(&sub).unwrap();
            let (script, log) = analysis_engine_script(&sub);
            let (process, _reader) = EngineProcess::new(script).await.unwrap();
            state.engine_processes.insert(
                (tab.to_string(), engine.to_string()),
                Arc::new(Mutex::new(process)),
            );
            if tab == "t1" {
                kept.push(
                    state
                        .engine_processes
                        .get(&(tab.to_string(), engine.to_string()))
                        .unwrap()
                        .value()
                        .clone(),
                );
            }
            logs.push(log);
        }
        assert_eq!(kept.len(), 2);

        kill_engines("t1".to_string(), state.clone()).await.unwrap();
        assert_eq!(state.engine_processes.len(), 1);
        assert!(state
            .engine_processes
            .contains_key(&("t2".to_string(), "c".to_string())));
        // both t1 engines were asked to quit; the t2 engine was not
        engine_log_containing(&logs[0], "quit\n").await;
        engine_log_containing(&logs[1], "quit\n").await;
        let untouched = std::fs::read_to_string(&logs[2]).unwrap();
        assert!(!untouched.contains("quit"));
        drop(kept);

        // a tab without processes is a no-op
        kill_engines("nope".to_string(), state.clone())
            .await
            .unwrap();
        assert_eq!(state.engine_processes.len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_engine_stops_one_process_and_tolerates_missing_ones() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = analysis_engine_script(dir.path());
        let (process, _reader) = EngineProcess::new(script).await.unwrap();
        let app = mock_app();
        let state = app.state::<crate::AppState>();
        state.engine_processes.insert(
            ("t".to_string(), "e".to_string()),
            Arc::new(Mutex::new(process)),
        );

        kill_engine("e".to_string(), "t".to_string(), state.clone())
            .await
            .unwrap();
        let process = state
            .engine_processes
            .get(&("t".to_string(), "e".to_string()))
            .unwrap();
        assert!(!process.lock().await.running);
        engine_log_containing(&log, "\nquit\n").await;

        kill_engine("missing".to_string(), "t".to_string(), state.clone())
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_engine_stops_one_process_and_tolerates_missing_ones() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = analysis_engine_script(dir.path());
        let (mut process, _reader) = EngineProcess::new(script).await.unwrap();
        process.go(&GoMode::Infinite).await.unwrap();
        let app = mock_app();
        let state = app.state::<crate::AppState>();
        state.engine_processes.insert(
            ("t".to_string(), "e".to_string()),
            Arc::new(Mutex::new(process)),
        );

        stop_engine("e".to_string(), "t".to_string(), state.clone())
            .await
            .unwrap();
        let process = state
            .engine_processes
            .get(&("t".to_string(), "e".to_string()))
            .unwrap();
        assert!(!process.lock().await.running);
        engine_log_containing(&log, "\nstop\n").await;

        stop_engine("missing".to_string(), "t".to_string(), state.clone())
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn get_engine_logs_returns_the_process_logs_and_an_empty_list_for_missing_ones() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = analysis_engine_script(dir.path());
        let (process, _reader) = EngineProcess::new(script).await.unwrap();
        let app = mock_app();
        let state = app.state::<crate::AppState>();
        state.engine_processes.insert(
            ("t".to_string(), "e".to_string()),
            Arc::new(Mutex::new(process)),
        );

        let logs = get_engine_logs("e".to_string(), "t".to_string(), state.clone())
            .await
            .unwrap();
        assert!(logs
            .iter()
            .any(|l| matches!(l, EngineLog::Gui(g) if g == "uci\n")));

        let missing = get_engine_logs("missing".to_string(), "t".to_string(), state.clone())
            .await
            .unwrap();
        assert!(missing.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn get_engine_config_reads_the_id_and_the_options() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = config_engine_script(dir.path());
        let config = get_engine_config(script).await.unwrap();
        assert_eq!(config.name, "FakeEngine 1.0");
        assert_eq!(config.options.len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn every_chess_command_answers_tauri_ipc() {
        // the direct-call tests never run the #[tauri::command] wrappers;
        // this exercises all eight through the IPC layer, which also proves
        // the camelCase wire format the generated bindings describe
        let dir = tempfile::tempdir().unwrap();
        let (search_script, _log) = search_engine_script(dir.path());
        let (analysis_script, _log2) = analysis_engine_script(dir.path());
        let (config_script, _log3) = config_engine_script(dir.path());
        let app = mock_app();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();

        let ipc = |cmd: &str, args: serde_json::Value| -> serde_json::Value {
            let body = tauri::test::get_ipc_response(
                &webview,
                tauri::webview::InvokeRequest {
                    cmd: cmd.into(),
                    callback: tauri::ipc::CallbackFn(0),
                    error: tauri::ipc::CallbackFn(1),
                    url: "tauri://localhost".parse().unwrap(),
                    body: tauri::ipc::InvokeBody::Json(args),
                    headers: Default::default(),
                    invoke_key: tauri::test::INVOKE_KEY.to_string(),
                },
            )
            .unwrap();
            body.deserialize().unwrap()
        };

        let go_mode = serde_json::json!({ "t": "Depth", "c": 1 });
        let engine_opts = serde_json::json!({
            "fen": START_FEN,
            "moves": [],
            "extraOptions": [],
        });

        ipc("kill_engines", serde_json::json!({ "tab": "t1" }));
        ipc(
            "kill_engine",
            serde_json::json!({ "engine": "x", "tab": "t1" }),
        );
        ipc(
            "stop_engine",
            serde_json::json!({ "engine": "x", "tab": "t1" }),
        );
        let logs: Vec<serde_json::Value> = serde_json::from_value(ipc(
            "get_engine_logs",
            serde_json::json!({ "engine": "x", "tab": "t1" }),
        ))
        .unwrap();
        assert!(logs.is_empty());
        ipc("cancel_analysis", serde_json::json!({ "id": "a1" }));

        let config: serde_json::Value = ipc(
            "get_engine_config",
            serde_json::json!({ "path": config_script }),
        );
        assert_eq!(config["name"], "FakeEngine 1.0");

        let search: Option<serde_json::Value> = serde_json::from_value(ipc(
            "get_best_moves",
            serde_json::json!({
                "id": "e",
                "engine": search_script,
                "tab": "t",
                "goMode": go_mode,
                "options": engine_opts,
                "searchId": 1,
            }),
        ))
        .unwrap();
        assert!(search.is_none());

        let analyses: Vec<serde_json::Value> = serde_json::from_value(ipc(
            "analyze_game",
            serde_json::json!({
                "id": "a1",
                "engine": analysis_script,
                "goMode": go_mode,
                "options": {
                    "fen": START_FEN,
                    "moves": ["e2e4"],
                    "annotateNovelties": false,
                    "referenceDb": null,
                    "reversed": false,
                },
                "uciOptions": [],
            }),
        ))
        .unwrap();
        assert_eq!(analyses.len(), 2);
    }
}
