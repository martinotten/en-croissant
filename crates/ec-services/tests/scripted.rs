#[cfg(unix)]
mod scripted {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::Stdio,
        thread::sleep,
        time::{Duration, Instant},
    };

    use ec_services::Analysis;
    use tempfile::TempDir;

    const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
    const AFTER_E4_FEN: &str = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";

    fn script(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("engine.sh");
        fs::write(&path, body).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    fn drain_until<F>(
        analysis: &mut Analysis,
        timeout: Duration,
        done: F,
    ) -> Vec<Result<String, String>>
    where
        F: Fn(&[Result<String, String>]) -> bool,
    {
        let deadline = Instant::now() + timeout;
        let mut events = Vec::new();
        loop {
            while let Some(event) = analysis.try_recv() {
                events.push(event);
                if done(&events) {
                    return events;
                }
            }
            if Instant::now() >= deadline {
                panic!("timed out waiting for analysis events: {events:?}");
            }
            sleep(Duration::from_millis(10));
        }
    }

    fn process_alive(pid: u32) -> bool {
        std::process::Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    #[test]
    fn start_rejects_invalid_fen_and_missing_engine() {
        let err = Analysis::start(
            PathBuf::from("/nonexistent/engine"),
            "not a fen".to_string(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid FEN"), "{err}");

        let err = Analysis::start(PathBuf::from("/nonexistent/engine"), START_FEN.to_string())
            .unwrap_err();
        assert!(err.to_string().contains("failed to start engine"), "{err}");
    }

    #[test]
    fn streams_formatted_score_pv_and_terminal_bestmove() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'id name ScriptedEngine\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 1 score cp 35 pv e2e4 e7e5\n'
      printf 'info depth 2 score mate 3 pv e2e4 e7e5 g1f3\n'
      printf 'info depth 1 score cp 20 pv d2d4\n'
      printf 'info depth 2 multipv 2 score cp 15 pv d2d4\n'
      printf 'bestmove e2e4\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        );

        let mut analysis = Analysis::start(engine, START_FEN.to_string()).unwrap();
        let events = drain_until(
            &mut analysis,
            Duration::from_secs(5),
            |events| matches!(events.last(), Some(Ok(line)) if line.starts_with("bestmove")),
        );
        let lines: Vec<&str> = events
            .iter()
            .map(|event| event.as_deref().unwrap())
            .collect();
        assert!(lines.ends_with(&["+M3 e4 e5 Nf3", "bestmove e2e4"]));

        let log = fs::read_to_string(dir.path().join("engine.log")).unwrap();
        assert!(log.contains("uci\n"));
        assert!(log.contains("setoption name UCI_Chess960 value false\n"));
        assert!(log.contains("isready\n"));
        assert!(log.contains(&format!("position fen {START_FEN}\n")));
        assert!(log.contains("go infinite\n"));

        drop(analysis);
    }

    #[test]
    fn normalizes_black_to_move_scores_to_white_perspective() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 1 score cp 35 pv e7e5 g1f3\n'
      printf 'bestmove e7e5\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        );

        let mut analysis = Analysis::start(engine, AFTER_E4_FEN.to_string()).unwrap();
        let events = drain_until(
            &mut analysis,
            Duration::from_secs(5),
            |events| matches!(events.last(), Some(Ok(line)) if line.starts_with("bestmove")),
        );
        assert_eq!(events[0].as_deref().unwrap(), "-0.35 e5 Nf3");
        assert_eq!(events[1].as_deref().unwrap(), "bestmove e7e5");
        drop(analysis);
    }

    #[test]
    fn reports_disconnect_after_the_last_update() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 1 score cp 14 pv e2e4\n'
      exit 0
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        );

        let mut analysis = Analysis::start(engine, START_FEN.to_string()).unwrap();
        let events = drain_until(&mut analysis, Duration::from_secs(5), |events| {
            events.iter().any(|event| event.is_err())
        });
        assert_eq!(events[0].as_deref().unwrap(), "+0.14 e4");
        assert!(events[1].as_ref().unwrap_err().contains("disconnected"));
        assert!(analysis.try_recv().is_none());
    }

    #[test]
    fn reports_handshake_failure_synchronously() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci) exit 1 ;;
  esac
done
"#,
        );

        let err = Analysis::start(engine, START_FEN.to_string()).unwrap_err();
        assert!(err.to_string().contains("disconnected"), "{err}");
    }

    #[test]
    fn drop_cancels_and_reaps_without_blocking_the_caller() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
echo $$ > "$(dirname "$0")/engine.pid"
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      sleep 60 &
      echo $! > "$(dirname "$0")/child.pid"
      wait
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        );

        let analysis = Analysis::start(engine, START_FEN.to_string()).unwrap();
        let pid_path = dir.path().join("engine.pid");
        let child_pid_path = dir.path().join("child.pid");
        let deadline = Instant::now() + Duration::from_secs(5);
        let read_pid = |path: &Path| fs::read_to_string(path).ok()?.trim().parse::<u32>().ok();
        let (pid, child_pid) = loop {
            if let (Some(pid), Some(child_pid)) = (read_pid(&pid_path), read_pid(&child_pid_path)) {
                break (pid, child_pid);
            }
            assert!(
                Instant::now() < deadline,
                "engine did not write its pid files"
            );
            sleep(Duration::from_millis(10));
        };
        assert!(process_alive(pid), "engine should be running before drop");

        let started = Instant::now();
        drop(analysis);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "drop blocked the caller for {:?}",
            started.elapsed()
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        while process_alive(pid) || process_alive(child_pid) {
            assert!(
                Instant::now() < deadline,
                "engine processes ({pid}, {child_pid}) were not reaped after drop"
            );
            sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn launch_is_non_blocking_and_delivers_startup_errors_through_the_receiver() {
        let mut analysis = Analysis::launch(
            PathBuf::from("/nonexistent/engine"),
            "not a fen".to_string(),
        );
        let events = drain_until(&mut analysis, Duration::from_secs(5), |events| {
            events.iter().any(|event| event.is_err())
        });
        assert_eq!(events.len(), 1);
        assert!(
            events[0].as_ref().unwrap_err().contains("invalid FEN"),
            "{events:?}"
        );

        let mut analysis =
            Analysis::launch(PathBuf::from("/nonexistent/engine"), START_FEN.to_string());
        let events = drain_until(&mut analysis, Duration::from_secs(5), |events| {
            events.iter().any(|event| event.is_err())
        });
        assert_eq!(events.len(), 1);
        assert!(
            events[0]
                .as_ref()
                .unwrap_err()
                .contains("failed to start engine"),
            "{events:?}"
        );
    }

    #[test]
    fn launch_coalesces_intermediate_updates_into_a_bounded_mailbox() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      i=1
      while [ "$i" -le 40 ]; do
        printf 'info depth 1 score cp %s pv e2e4\n' "$i"
        i=$((i + 1))
      done
      printf 'bestmove e2e4\n'
      ;;
    quit) : > "$(dirname "$0")/done"; exit 0 ;;
  esac
done
"#,
        );

        let mut analysis = Analysis::launch(engine, START_FEN.to_string());
        let done = dir.path().join("done");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done.exists() {
            assert!(Instant::now() < deadline, "engine did not finish emitting");
            sleep(Duration::from_millis(10));
        }
        // The worker sends quit only after publishing the terminal event.
        let mut events = Vec::new();
        while let Some(event) = analysis.try_recv() {
            events.push(event);
        }
        assert_eq!(
            events,
            vec![Ok("+0.40 e4".to_string()), Ok("bestmove e2e4".to_string())]
        );
        assert!(analysis.try_recv().is_none());
    }

    #[test]
    fn drop_cancels_during_startup_and_reaps_the_engine() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
echo $$ > "$(dirname "$0")/engine.pid"
while IFS= read -r cmd; do
  case "$cmd" in
    uci) sleep 60 ;;
  esac
done
"#,
        );

        let analysis = Analysis::launch(engine, START_FEN.to_string());
        let pid_path = dir.path().join("engine.pid");
        let deadline = Instant::now() + Duration::from_secs(5);
        let pid = loop {
            if let Ok(text) = fs::read_to_string(&pid_path) {
                if let Ok(pid) = text.trim().parse::<u32>() {
                    break pid;
                }
            }
            assert!(Instant::now() < deadline, "engine did not write its pid");
            sleep(Duration::from_millis(10));
        };

        let started = Instant::now();
        drop(analysis);
        assert!(started.elapsed() < Duration::from_secs(1));
        let deadline = Instant::now() + Duration::from_secs(5);
        while process_alive(pid) {
            assert!(Instant::now() < deadline, "startup engine was not reaped");
            sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn launch_multi_streams_ordered_lines_joined_by_newline() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 1 multipv 2 score cp 15 pv d2d4 d7d5\n'
      printf 'info depth 1 multipv 1 score cp 35 pv e2e4 e7e5\n'
      printf 'info depth 2 multipv 2 score cp 20 pv d2d4 d7d5 c2c4\n'
      printf 'info depth 2 multipv 1 score cp 40 pv e2e4 e7e5 g1f3\n'
      printf 'bestmove e2e4\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        );

        let mut analysis = Analysis::launch_multi(engine, START_FEN.to_string(), 2);
        let events = drain_until(
            &mut analysis,
            Duration::from_secs(5),
            |events| matches!(events.last(), Some(Ok(line)) if line.starts_with("bestmove")),
        );
        let evaluation = events
            .iter()
            .rev()
            .find_map(|event| match event {
                Ok(line) if !line.starts_with("bestmove") => Some(line.as_str()),
                _ => None,
            })
            .unwrap();
        assert_eq!(evaluation, "+0.40 e4 e5 Nf3\n+0.20 d4 d5 c4");
        assert_eq!(events.last().unwrap().as_deref(), Ok("bestmove e2e4"));

        let log = fs::read_to_string(dir.path().join("engine.log")).unwrap();
        assert!(log.contains("setoption name MultiPV value 2\n"), "{log}");
        drop(analysis);
    }

    #[test]
    fn launch_configured_sends_saved_options_before_multipv() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*) printf 'info depth 1 multipv 1 score cp 35 pv e2e4\nbestmove e2e4\n' ;;
    quit) exit 0 ;;
  esac
done
"#,
        );
        let options = vec![
            ("Threads".to_string(), "4".to_string()),
            ("Hash".to_string(), "256".to_string()),
            ("MultiPV".to_string(), "5".to_string()),
            ("SyzygyPath".to_string(), "/tb with spaces".to_string()),
        ];
        let mut analysis = Analysis::launch_configured(engine, START_FEN.to_string(), 2, options);
        drain_until(
            &mut analysis,
            Duration::from_secs(5),
            |events| matches!(events.last(), Some(Ok(line)) if line.starts_with("bestmove")),
        );
        drop(analysis);
        let log = fs::read_to_string(dir.path().join("engine.log")).unwrap();
        let sent: Vec<&str> = log.lines().take_while(|line| *line != "isready").collect();
        assert_eq!(
            sent,
            [
                "uci",
                "setoption name Threads value 4",
                "setoption name Hash value 256",
                "setoption name SyzygyPath value /tb with spaces",
                "setoption name UCI_Chess960 value false",
                "setoption name MultiPV value 2",
            ]
        );
    }

    #[test]
    fn launch_configured_rejects_options_that_inject_commands() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            "#!/bin/sh\necho started >> \"$(dirname \"$0\")/ran\"\n",
        );
        let options = vec![("Hash".to_string(), "16\ngo infinite".to_string())];
        let mut analysis = Analysis::launch_configured(engine, START_FEN.to_string(), 1, options);
        let events = drain_until(&mut analysis, Duration::from_secs(5), |events| {
            !events.is_empty()
        });
        assert!(
            matches!(&events[0], Err(error) if error.contains("invalid engine option")),
            "{events:?}"
        );
        assert!(
            !dir.path().join("ran").exists(),
            "the engine must not start"
        );
    }

    #[test]
    fn launch_multi_with_one_line_preserves_single_pv_formatting() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 1 multipv 1 score cp 35 pv e2e4 e7e5\n'
      printf 'info depth 1 multipv 2 score cp 15 pv d2d4\n'
      printf 'bestmove e2e4\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        );

        let mut analysis = Analysis::launch_multi(engine, START_FEN.to_string(), 1);
        let events = drain_until(
            &mut analysis,
            Duration::from_secs(5),
            |events| matches!(events.last(), Some(Ok(line)) if line.starts_with("bestmove")),
        );
        assert!(
            events.contains(&Ok("+0.35 e4 e5".to_string())),
            "{events:?}"
        );
        assert!(
            events
                .iter()
                .filter_map(|event| event.as_ref().ok())
                .filter(|line| !line.starts_with("bestmove"))
                .all(|line| !line.contains('\n') && !line.contains("d4")),
            "{events:?}"
        );
        let log = fs::read_to_string(dir.path().join("engine.log")).unwrap();
        assert!(log.contains("setoption name MultiPV value 1\n"), "{log}");
        drop(analysis);
    }

    #[test]
    fn launch_multi_rejects_out_of_range_line_counts() {
        for lines in [0, 6, u16::MAX] {
            let mut analysis = Analysis::launch_multi(
                PathBuf::from("/nonexistent/engine"),
                START_FEN.to_string(),
                lines,
            );
            let event = analysis.try_recv();
            let error = event.unwrap().unwrap_err();
            assert!(error.contains("between 1 and 5"), "{error}");
            assert!(analysis.try_recv().is_none());
        }
    }

    #[test]
    fn next_event_returns_typed_multipv_lines_and_raw_info_lines() {
        use ec_services::AnalysisEvent;
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 3 seldepth 7 multipv 2 score cp 15 pv d2d4 d7d5\n'
      printf 'info depth 4 seldepth 9 multipv 1 score cp 35 pv e2e4 e7e5\n'
      printf 'bestmove e2e4\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        );
        let mut analysis = Analysis::launch_multi(engine, START_FEN.to_string(), 2);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut last_lines = Vec::new();
        let mut raw = Vec::new();
        let mut best = None;
        loop {
            while let Some(event) = analysis.next_event() {
                match event {
                    AnalysisEvent::Evaluation {
                        lines,
                        raw: lines_raw,
                    } => {
                        raw.extend(lines_raw);
                        if !lines.is_empty() {
                            last_lines = lines;
                        }
                    }
                    AnalysisEvent::BestMove(mv) => best = Some(mv),
                    AnalysisEvent::Error(error) => panic!("engine failed: {error}"),
                }
            }
            if best.is_some() {
                break;
            }
            assert!(Instant::now() < deadline, "timed out");
            sleep(Duration::from_millis(10));
        }
        assert_eq!(best.as_deref(), Some("e2e4"));
        assert_eq!(last_lines.len(), 2);
        assert_eq!(last_lines[0].multipv, 1);
        assert_eq!(last_lines[0].score, ec_services::AnalysisScore::Cp(35));
        assert_eq!(last_lines[0].depth, 4);
        assert_eq!(last_lines[0].seldepth, 9);
        assert_eq!(last_lines[0].pv_uci, vec!["e2e4", "e7e5"]);
        assert_eq!(last_lines[0].pv_san, vec!["e4", "e5"]);
        assert!(last_lines[0].win_chance > 50.0);
        assert_eq!(last_lines[1].multipv, 2);
        assert_eq!(last_lines[1].pv_san, vec!["d4", "d5"]);
        assert!(raw
            .iter()
            .any(|line| line.contains("info depth 3 seldepth 7 multipv 2")));
        analysis.shutdown();
    }

    #[test]
    fn launch_with_go_sends_the_requested_go_command() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 1 score cp 35 pv e2e4\n'
      printf 'bestmove e2e4\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        );
        let mut analysis = Analysis::launch_with_go(
            engine,
            START_FEN.to_string(),
            1,
            Vec::new(),
            ec_services::game_analysis::GoMode::Depth(12),
        );
        drain_until(
            &mut analysis,
            Duration::from_secs(5),
            |events| matches!(events.last(), Some(Ok(line)) if line.starts_with("bestmove")),
        );
        drop(analysis);
        let log = fs::read_to_string(dir.path().join("engine.log")).unwrap();
        assert!(log.contains("go depth 12\n"), "{log}");
    }

    #[test]
    fn shutdown_cancels_reaps_and_joins_before_returning() {
        let dir = TempDir::new().unwrap();
        let engine = script(
            dir.path(),
            r#"#!/bin/sh
echo $$ > "$(dirname "$0")/engine.pid"
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      sleep 60 &
      echo $! > "$(dirname "$0")/child.pid"
      wait
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        );

        let analysis = Analysis::launch(engine, START_FEN.to_string());
        let pid_path = dir.path().join("engine.pid");
        let child_pid_path = dir.path().join("child.pid");
        let deadline = Instant::now() + Duration::from_secs(5);
        let read_pid = |path: &Path| fs::read_to_string(path).ok()?.trim().parse::<u32>().ok();
        let (pid, child_pid) = loop {
            if let (Some(pid), Some(child_pid)) = (read_pid(&pid_path), read_pid(&child_pid_path)) {
                break (pid, child_pid);
            }
            assert!(
                Instant::now() < deadline,
                "engine did not write its pid files"
            );
            sleep(Duration::from_millis(10));
        };

        analysis.shutdown();
        assert!(!process_alive(pid), "engine pid {pid} survived shutdown");
        assert!(
            !process_alive(child_pid),
            "engine child pid {child_pid} survived shutdown"
        );
    }
}
