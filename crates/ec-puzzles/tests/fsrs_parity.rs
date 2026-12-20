use ec_puzzles::{create_empty_card, Card, Fsrs, FsrsError, FsrsParameters, Grade, Rating, State};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Fixture {
    params: FixtureParams,
    cases: Vec<FixtureCase>,
}

#[derive(Debug, Deserialize)]
struct FixtureParams {
    request_retention: f64,
    maximum_interval: i64,
    w: Vec<f64>,
    enable_fuzz: bool,
}

#[derive(Debug, Deserialize)]
struct FixtureCase {
    name: String,
    created: i64,
    initial: FixtureCard,
    steps: Vec<FixtureStep>,
}

#[derive(Debug, Deserialize)]
struct FixtureStep {
    at: i64,
    grade: String,
    result: FixtureCard,
    log: FixtureLog,
    options: FixtureOptions,
}

#[derive(Debug, Deserialize)]
struct FixtureOptions {
    again: FixtureCard,
    hard: FixtureCard,
    good: FixtureCard,
    easy: FixtureCard,
}

#[derive(Debug, Deserialize, PartialEq)]
struct FixtureCard {
    due: i64,
    stability: f64,
    difficulty: f64,
    elapsed_days: i64,
    scheduled_days: i64,
    reps: u32,
    lapses: u32,
    state: u8,
    last_review: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct FixtureLog {
    rating: u8,
    state: u8,
    due: i64,
    stability: f64,
    difficulty: f64,
    elapsed_days: i64,
    last_elapsed_days: i64,
    scheduled_days: i64,
    review: i64,
}

fn approx_eq(actual: f64, expected: f64, context: &str) {
    let difference = (actual - expected).abs();
    let scale = expected.abs().max(1.0);
    assert!(
        difference <= 1e-9 * scale,
        "{context}: expected {expected:?}, got {actual:?} (difference {difference:?})"
    );
}

fn assert_card_matches(actual: &Card, expected: &FixtureCard, context: &str) {
    assert_eq!(actual.due, expected.due, "{context}: due");
    assert_eq!(actual.state as u8, expected.state, "{context}: state");
    assert_eq!(
        actual.elapsed_days, expected.elapsed_days,
        "{context}: elapsed_days"
    );
    assert_eq!(
        actual.scheduled_days, expected.scheduled_days,
        "{context}: scheduled_days"
    );
    assert_eq!(actual.reps, expected.reps, "{context}: reps");
    assert_eq!(actual.lapses, expected.lapses, "{context}: lapses");
    assert_eq!(
        actual.last_review, expected.last_review,
        "{context}: last_review"
    );
    approx_eq(
        actual.stability,
        expected.stability,
        &format!("{context}: stability"),
    );
    approx_eq(
        actual.difficulty,
        expected.difficulty,
        &format!("{context}: difficulty"),
    );
}

fn card_from_fixture(card: &FixtureCard) -> Card {
    Card {
        due: card.due,
        stability: card.stability,
        difficulty: card.difficulty,
        elapsed_days: card.elapsed_days,
        scheduled_days: card.scheduled_days,
        reps: card.reps,
        lapses: card.lapses,
        state: State::from_u8(card.state).unwrap(),
        last_review: card.last_review,
    }
}

#[test]
fn matches_committed_ts_fsrs_fixture_exactly() {
    let fixture: Fixture = serde_json::from_str(include_str!("../fixtures/fsrs.json")).unwrap();
    let weights: [f64; 17] = fixture
        .params
        .w
        .as_slice()
        .try_into()
        .expect("17 FSRS weights");
    let parameters = FsrsParameters {
        request_retention: fixture.params.request_retention,
        maximum_interval: fixture.params.maximum_interval,
        w: weights,
        enable_fuzz: fixture.params.enable_fuzz,
    };
    assert_eq!(parameters, FsrsParameters::app_defaults());
    let scheduler = Fsrs::new(parameters);

    for case in &fixture.cases {
        let initial = create_empty_card(case.created);
        assert_eq!(
            initial,
            card_from_fixture(&case.initial),
            "{}: initial",
            case.name
        );
        let mut card = initial;

        for (step_index, step) in case.steps.iter().enumerate() {
            let grade = Grade::parse(&step.grade)
                .unwrap_or_else(|| panic!("unknown grade {:?}", step.grade));
            let context = format!("{} step {step_index}", case.name);
            let record_log = scheduler.repeat(&card, step.at);

            let option_cards = [
                (Grade::Again, &step.options.again),
                (Grade::Hard, &step.options.hard),
                (Grade::Good, &step.options.good),
                (Grade::Easy, &step.options.easy),
            ];
            for (option_grade, expected_card) in option_cards {
                assert_card_matches(
                    &record_log.get(option_grade).card,
                    expected_card,
                    &format!("{context} option {option_grade:?}"),
                );
            }

            let chosen = record_log.get(grade);
            assert_card_matches(
                &chosen.card,
                &step.result,
                &format!("{context} chosen result"),
            );

            assert_eq!(
                chosen.log.rating as u8, step.log.rating,
                "{context}: log rating"
            );
            assert_eq!(
                chosen.log.state as u8, step.log.state,
                "{context}: log state"
            );
            assert_eq!(chosen.log.due, step.log.due, "{context}: log due");
            assert_eq!(chosen.log.review, step.log.review, "{context}: log review");
            assert_eq!(
                chosen.log.elapsed_days, step.log.elapsed_days,
                "{context}: log elapsed_days"
            );
            assert_eq!(
                chosen.log.last_elapsed_days, step.log.last_elapsed_days,
                "{context}: log last_elapsed_days"
            );
            assert_eq!(
                chosen.log.scheduled_days, step.log.scheduled_days,
                "{context}: log scheduled_days"
            );
            approx_eq(
                chosen.log.stability,
                step.log.stability,
                &format!("{context}: log stability"),
            );
            approx_eq(
                chosen.log.difficulty,
                step.log.difficulty,
                &format!("{context}: log difficulty"),
            );

            card = chosen.card.clone();
        }
    }
}

#[test]
fn rollback_restores_previous_card_and_rejects_manual() {
    let scheduler = Fsrs::app_defaults();
    let start = 1_768_478_400_000_i64;
    let card = create_empty_card(start);
    let log = scheduler.repeat_grade(&card, start, Grade::Good);
    assert_eq!(log.card.state, State::Learning);
    let restored = scheduler.rollback(&log.card, &log.log).unwrap();
    assert_eq!(restored, card);

    let forgotten = scheduler.forget(&log.card, start + 60_000, true);
    assert_eq!(forgotten.log.rating, Rating::Manual);
    assert_eq!(forgotten.card.state, State::New);
    assert_eq!(forgotten.card.reps, 0);
    assert_eq!(forgotten.card.lapses, 0);
    assert_eq!(forgotten.card.due, start + 60_000);
    assert_eq!(forgotten.card.last_review, Some(start));
    assert!(matches!(
        scheduler.rollback(&forgotten.card, &forgotten.log),
        Err(FsrsError::ManualRollback)
    ));
}

#[test]
fn retrievability_only_applies_to_review_cards() {
    let scheduler = Fsrs::app_defaults();
    let start = 1_768_478_400_000_i64;
    let new_card = create_empty_card(start);
    assert_eq!(scheduler.get_retrievability(&new_card, start), None);

    let review_card = Card {
        due: start,
        stability: 10.0,
        difficulty: 5.0,
        elapsed_days: 0,
        scheduled_days: 10,
        reps: 2,
        lapses: 0,
        state: State::Review,
        last_review: Some(start - 5 * 24 * 60 * 60 * 1000),
    };
    let retrievability = scheduler.get_retrievability(&review_card, start).unwrap();
    assert!((50.0..=100.0).contains(&retrievability));
}

#[test]
fn default_parameters_match_ts_fsrs_defaults() {
    let parameters = FsrsParameters::default();
    assert_eq!(parameters.request_retention, 0.9);
    assert_eq!(parameters.maximum_interval, 36_500);
    assert!(!parameters.enable_fuzz);
    assert_eq!(parameters.w.len(), 17);
    assert!(FsrsParameters::app_defaults().enable_fuzz);
    // Good on a new card enters Learning with due in 10 minutes and keeps
    // scheduled_days from the input card (0).
    assert_eq!(scheduler_default_good_scheduled_days(), 0);
}

fn scheduler_default_good_scheduled_days() -> i64 {
    let scheduler = Fsrs::default();
    let start = 1_768_478_400_000_i64;
    let card = create_empty_card(start);
    let result = scheduler.repeat_grade(&card, start, Grade::Good);
    assert_eq!(result.card.due, start + 10 * 60_000);
    assert_eq!(result.log.rating, Rating::Good);
    result.card.scheduled_days
}
