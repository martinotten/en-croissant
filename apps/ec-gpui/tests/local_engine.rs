use std::time::{Duration, Instant};

#[test]
#[ignore = "requires a trusted local EC_UCI_ENGINE"]
fn evaluates_complete_line() {
    let path = std::env::var_os("EC_UCI_ENGINE").unwrap();
    let mut tree = ec_domain::Tree::default();
    let mut positions = vec![tree.fen()];
    for san in ["e4", "e5", "Nf3", "Nc6"] {
        tree.play(san).unwrap();
        positions.push(tree.fen());
    }
    let mut report = ec_services::report::Report::launch(path.into(), positions.clone(), 6);
    let start = Instant::now();
    for expected in positions {
        loop {
            if let Some(update) = report.try_recv() {
                let (fen, score) = update.unwrap();
                assert_eq!(fen, expected);
                assert!(score.is_finite());
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "engine report timed out"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    if let Some(worker) = report.cancel() {
        worker.join().unwrap();
    }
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
