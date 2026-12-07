use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use shakmaty::{fen::Fen, uci::UciMove, CastlingMode, Chess, EnPassantMode, Position};
use vampirc_uci::{parse_one, UciMessage};

use crate::{
    db::{is_position_in_db, GameQuery, PositionQueryJs},
    engine::{EngineOption, GoMode},
    error::Error,
    progress::update_progress,
    AppState,
};

use super::{
    eval::naive_eval,
    process::EngineProcess,
    types::{AnalysisOptions, EngineOptions, MoveAnalysis},
    uci::parse_uci_attrs,
};

/// Expand `fen` + `moves` into the list of positions to analyse:
/// `(position fen, move prefix leading to it, sacrifice flag)`.
///
/// The first entry is the starting position itself (empty move prefix).
/// A position is only appended while the game is not over, and its flag is
/// set when the naive evaluation drops by more than 100 centipawns because
/// of the last move — i.e. the mover just hung material.
fn build_analysis_fens(
    fen: &Fen,
    moves: &[String],
) -> Result<Vec<(Fen, Vec<String>, bool)>, Error> {
    let setup = fen.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);

    let mut chess: Chess = setup.position(castling_mode)?;
    let mut fens: Vec<(Fen, Vec<String>, bool)> = vec![(fen.clone(), vec![], false)];

    moves
        .iter()
        .enumerate()
        .try_for_each(|(i, m)| -> Result<(), Error> {
            let uci = UciMove::from_ascii(m.as_bytes())?;
            let m = uci.to_move(&chess)?;
            let previous_pos = chess.clone();
            chess.play_unchecked(m);
            let current_pos = chess.clone();
            if !chess.is_game_over() {
                let prev_eval = naive_eval(&previous_pos);
                let cur_eval = -naive_eval(&current_pos);
                fens.push((
                    Fen::from_position(&current_pos, EnPassantMode::Legal),
                    moves.iter().take(i + 1).cloned().collect(),
                    prev_eval > cur_eval + 100,
                ));
            }
            Ok(())
        })?;

    Ok(fens)
}

#[tauri::command]
#[specta::specta]
pub async fn cancel_analysis(id: String, state: tauri::State<'_, AppState>) -> Result<(), Error> {
    if let Some(flag) = state.analysis_cancel_flags.get(&id) {
        flag.store(true, Ordering::SeqCst);
    }
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn analyze_game(
    id: String,
    engine: String,
    go_mode: GoMode,
    options: AnalysisOptions,
    uci_options: Vec<EngineOption>,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<Vec<MoveAnalysis>, Error> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    state
        .analysis_cancel_flags
        .insert(id.clone(), cancel_flag.clone());

    let path = PathBuf::from(&engine);
    let mut analysis: Vec<MoveAnalysis> = Vec::new();

    let (mut proc, mut reader) = EngineProcess::new(path).await?;

    let fen = Fen::from_ascii(options.fen.as_bytes())?;
    let mut fens = build_analysis_fens(&fen, &options.moves)?;

    if options.reversed {
        fens.reverse();
    }

    let mut novelty_found = false;

    for (i, (_, moves, _)) in fens.iter().enumerate() {
        if cancel_flag.load(Ordering::SeqCst) {
            proc.kill().await?;
            state.analysis_cancel_flags.remove(&id);
            return Err(Error::AnalysisCancelled);
        }

        update_progress(
            &state.progress_state,
            &app,
            id.clone(),
            (i as f32 / fens.len() as f32) * 100.0,
            false,
        )?;

        let mut extra_options = uci_options.clone();
        if !extra_options.iter().any(|x| x.name == "MultiPV") {
            extra_options.push(EngineOption {
                name: "MultiPV".to_string(),
                value: "2".to_string(),
            });
        } else {
            extra_options.iter_mut().for_each(|x| {
                if x.name == "MultiPV" {
                    x.value = "2".to_string();
                }
            });
        }

        proc.set_options(EngineOptions {
            fen: options.fen.clone(),
            moves: moves.clone(),
            extra_options,
        })
        .await?;

        proc.go(&go_mode).await?;

        let mut current_analysis = MoveAnalysis::default();
        while let Ok(Some(line)) = reader.next_line().await {
            match parse_one(&line) {
                UciMessage::Info(attrs) => {
                    if let Ok(best_moves) =
                        parse_uci_attrs(attrs, &proc.options.fen.parse()?, moves)
                    {
                        let multipv = best_moves.multipv;
                        let cur_depth = best_moves.depth;
                        if multipv as usize == proc.best_moves.len() + 1 {
                            proc.best_moves.push(best_moves);
                            if multipv == proc.real_multipv {
                                if proc.best_moves.iter().all(|x| x.depth == cur_depth)
                                    && cur_depth >= proc.last_depth
                                {
                                    current_analysis.best = proc.best_moves.clone();
                                    proc.last_depth = cur_depth;
                                }
                                assert_eq!(proc.best_moves.len(), proc.real_multipv as usize);
                                proc.best_moves.clear();
                            }
                        }
                    }
                }
                UciMessage::BestMove { .. } => {
                    break;
                }
                _ => {}
            }
        }
        analysis.push(current_analysis);
    }

    if options.reversed {
        analysis.reverse();
        fens.reverse();
    }

    for (i, analysis) in analysis.iter_mut().enumerate() {
        let fen = &fens[i].0;
        // let query = PositionQuery::exact_from_fen(&fen.to_string())?;
        let query = PositionQueryJs {
            fen: fen.to_string(),
            type_: "exact".to_string(),
        };

        analysis.is_sacrifice = fens[i].2;
        if options.annotate_novelties && !novelty_found {
            if let Some(reference) = options.reference_db.clone() {
                analysis.novelty = !is_position_in_db(
                    reference,
                    GameQuery::new().position(query.clone()).clone(),
                    state.clone(),
                )
                .await?;
                if analysis.novelty {
                    novelty_found = true;
                }
            } else {
                return Err(Error::MissingReferenceDatabase);
            }
        }
    }
    update_progress(&state.progress_state, &app, id.clone(), 100.0, true)?;
    state.analysis_cancel_flags.remove(&id);
    Ok(analysis)
}

#[cfg(test)]
mod tests {
    use shakmaty::fen::Fen;

    use super::*;

    fn s(moves: &[&str]) -> Vec<String> {
        moves.iter().map(|m| m.to_string()).collect()
    }

    #[test]
    fn build_analysis_fens_without_moves_yields_only_the_start_position() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let fens = build_analysis_fens(&fen, &[]).unwrap();
        assert_eq!(fens.len(), 1);
        assert_eq!(fens[0].0, fen);
        assert!(fens[0].1.is_empty());
        assert!(!fens[0].2);
    }

    #[test]
    fn build_analysis_fens_accumulates_move_prefixes() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let moves = s(&["e2e4", "e7e5"]);
        let fens = build_analysis_fens(&fen, &moves).unwrap();
        // start + one position per played move
        assert_eq!(fens.len(), 3);
        assert!(fens[0].1.is_empty());
        assert_eq!(fens[1].1, s(&["e2e4"]));
        assert_eq!(fens[2].1, s(&["e2e4", "e7e5"]));
        assert_eq!(
            fens[1].0.to_string(),
            "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1"
        );
        assert_eq!(
            fens[2].0.to_string(),
            "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2"
        );
    }

    #[test]
    fn build_analysis_fens_flags_the_hanging_queen() {
        // 1.e4 e5 2.Qh5 Nc6 3.Qxf7?? — the queen lands next to the black
        // king and is simply taken, so the last position is a sacrifice.
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let moves = s(&["e2e4", "e7e5", "d1h5", "b8c6", "h5f7"]);
        let fens = build_analysis_fens(&fen, &moves).unwrap();
        assert_eq!(fens.len(), 6);
        assert!(!fens[0].2 && !fens[1].2 && !fens[2].2 && !fens[3].2 && !fens[4].2);
        assert!(fens[5].2, "Qxf7 hangs the queen to ...Kxf7");
    }

    #[test]
    fn build_analysis_fens_stops_before_the_mating_move() {
        // Fool's mate: 1.f3 e5 2.g4 Qh4#. The position after Qh4# is
        // game-over and therefore not appended.
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let moves = s(&["f2f3", "e7e5", "g2g4", "d8h4"]);
        let fens = build_analysis_fens(&fen, &moves).unwrap();
        assert_eq!(fens.len(), 4);
        assert_eq!(fens[3].1, s(&["f2f3", "e7e5", "g2g4"]));
    }

    #[test]
    fn build_analysis_fens_errors_on_an_unplayable_move() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let result = build_analysis_fens(&fen, &s(&["e2e9"]));
        assert!(result.is_err());
    }
}
