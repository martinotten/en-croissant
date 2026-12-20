use std::time::{Duration, Instant};

use ec_services::game_analysis::{
    AnalysisOptions, AnalysisProgress, CancelToken, FnNoveltyLookup, GoMode, analyze_game,
};
use shakmaty::fen::Fen;

#[test]
#[ignore = "requires a trusted local EC_UCI_ENGINE"]
fn evaluates_complete_line() {
    let path = std::env::var_os("EC_UCI_ENGINE").unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let report = runtime
        .block_on(async {
            let lookup = FnNoveltyLookup(|_: &Fen| Ok::<bool, std::convert::Infallible>(true));
            let progress = |_: AnalysisProgress| Ok::<(), std::convert::Infallible>(());
            analyze_game(
                path.into(),
                GoMode::Depth(6),
                AnalysisOptions {
                    fen: ec_domain::INITIAL_FEN.to_string(),
                    moves: ["e2e4", "e7e5", "g1f3", "b8c6"]
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                    annotate_novelties: false,
                    reference_db: None,
                    reversed: false,
                },
                Vec::new(),
                CancelToken::new(),
                progress,
                Some(&lookup),
            )
            .await
        })
        .unwrap();
    assert_eq!(report.len(), 5);
    assert!(report[0].best.len() >= 2);
    assert!(report[0].best[0].depth >= 1);
}

#[test]
#[ignore = "requires a trusted EC_UCI_ENGINE with MultiPV support"]
fn local_engine_multi_pv() {
    let path = std::env::var_os("EC_UCI_ENGINE").unwrap();
    let mut engine =
        ec_services::Analysis::launch_multi(path.into(), ec_domain::Tree::default().fen(), 3);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if let Some(update) = engine.try_recv()
            && update.unwrap().lines().count() == 3
        {
            engine.shutdown();
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("expected three principal variations");
}

#[test]
#[ignore = "requires EC_UCI_ENGINE pointing to a trusted local executable"]
fn local_engine_streams() {
    let path = std::env::var_os("EC_UCI_ENGINE").unwrap();
    let mut engine =
        ec_services::Analysis::start(path.into(), ec_domain::Tree::default().fen()).unwrap();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if let Some(update) = engine.try_recv() {
            let text = update.unwrap();
            println!("{text}");
            assert!(!text.is_empty());
            engine.shutdown();
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("engine did not publish analysis");
}
