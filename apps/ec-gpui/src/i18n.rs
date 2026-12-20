//! Self-contained translation catalog for the GPUI desktop client.

/// Languages available in the UI. The first entry is the fallback language.
pub const LANGUAGES: &[(&str, &str)] = &[("en", "English"), ("de", "Deutsch"), ("fr", "Français")];

// All windows share the preview language. Rendering and dialog creation
// happen on the GPUI thread; service and engine messages remain untouched.
thread_local! {
    static LOCALE:std::cell::Cell<&'static str>=const {std::cell::Cell::new("en")};
}

pub fn activate(locale: &str) {
    LOCALE.set(
        LANGUAGES
            .iter()
            .find(|(code, _)| *code == language(locale))
            .map(|l| l.0)
            .unwrap_or("en"),
    );
}

pub fn text(source: &'static str) -> &'static str {
    let locale = LOCALE.get();
    if locale == "en" {
        return source;
    }
    if let Some((key, _)) = EN.iter().find(|(_, value)| *value == source) {
        return tr(locale, key);
    }
    for (en, de, fr) in [
        ("Language", "Sprache", "Langue"),
        (
            "Recognizing board image…",
            "Schachbild wird erkannt…",
            "Reconnaissance du diagramme…",
        ),
        (
            "Check the recognized position, side to move and castling, then Apply.",
            "Erkannte Stellung, Zugrecht und Rochaden prüfen, dann übernehmen.",
            "Vérifiez la position reconnue, le trait et les roques, puis appliquez.",
        ),
        (
            "Settings are not saved",
            "Einstellungen werden nicht gespeichert",
            "Les paramètres ne sont pas enregistrés",
        ),
        ("Board colors", "Brettfarben", "Couleurs de l’échiquier"),
        ("Keyboard shortcuts", "Tastenkürzel", "Raccourcis clavier"),
        (
            "Recent files",
            "Zuletzt verwendete Dateien",
            "Fichiers récents",
        ),
        ("Remove", "Entfernen", "Supprimer"),
        ("Clear history", "Verlauf löschen", "Effacer l’historique"),
        ("Engine library", "Engines", "Moteurs"),
        ("Position", "Stellung", "Position"),
        ("New game", "Neue Partie", "Nouvelle partie"),
        (
            "Evaluate main line",
            "Hauptvariante analysieren",
            "Analyser la ligne principale",
        ),
        ("Cancel report", "Analyse abbrechen", "Annuler l’analyse"),
        ("Depth", "Tiefe", "Profondeur"),
        ("Result", "Ergebnis", "Résultat"),
        (
            "Choose UCI engine…",
            "UCI-Engine wählen…",
            "Choisir un moteur UCI…",
        ),
        (
            "Open a PGN or board image",
            "PGN oder Schachbild öffnen",
            "Ouvrir un PGN ou un diagramme",
        ),
        (
            "Preview settings · Esc returns to the board",
            "Vorschaueinstellungen · Esc kehrt zum Brett zurück",
            "Paramètres de l’aperçu · Échap revient à l’échiquier",
        ),
        ("Previous move", "Voriger Zug", "Coup précédent"),
        ("Next move", "Nächster Zug", "Coup suivant"),
        (
            "Move tab left",
            "Tab nach links",
            "Déplacer l’onglet à gauche",
        ),
        (
            "Move tab right",
            "Tab nach rechts",
            "Déplacer l’onglet à droite",
        ),
        ("Empty", "Leer", "Vide"),
        ("Pawn", "Bauer", "Pion"),
        ("King", "König", "Roi"),
    ] {
        if en == source {
            return if locale == "de" { de } else { fr };
        }
    }
    source
}

const EN: &[(&str, &str)] = &[
    // Toolbar and shared buttons.
    ("toolbar.home", "Home"),
    ("toolbar.new", "New"),
    ("toolbar.open", "Open"),
    ("toolbar.save_as", "Save As"),
    ("toolbar.setup", "Setup"),
    ("toolbar.report", "Report"),
    ("toolbar.join", "Join"),
    ("toolbar.split", "Split"),
    ("toolbar.undo", "Undo"),
    ("toolbar.redo", "Redo"),
    ("toolbar.back", "←"),
    ("toolbar.forward", "→"),
    ("toolbar.flip", "Flip"),
    ("toolbar.stop", "Stop"),
    ("toolbar.engine", "Engine…"),
    ("toolbar.settings", "Settings"),
    ("toolbar.move_tab_left", "‹"),
    ("toolbar.move_tab_right", "›"),
    ("toolbar.close", "Close"),
    ("toolbar.promote", "Promote"),
    ("toolbar.delete_line", "Delete line"),
    ("toolbar.copy_fen", "FEN"),
    ("toolbar.export_svg", "SVG"),
    ("toolbar.clear_marks", "Clear marks"),
    // Main board/panel strings.
    ("main.starting_position", "Starting position"),
    ("main.games", "Games ({games})"),
    ("main.moves_variations", "Moves & variations"),
    ("main.comment", "Comment"),
    ("main.promote_to", "Promote to"),
    ("piece.queen", "Queen"),
    ("piece.rook", "Rook"),
    ("piece.bishop", "Bishop"),
    ("piece.knight", "Knight"),
    ("main.new_from_clipboard_fen", "New from clipboard FEN"),
    ("main.choose_engine", "Choose engine…"),
    ("main.pv_lines", "PV lines"),
    ("main.recent_files", "Recent files · this session"),
    (
        "main.recent_engines",
        "Recent engines · select to run on this tab",
    ),
    // Status bar hints.
    (
        "status.choose_setup",
        "Choose a piece and click a square · Apply opens a new tab · Esc cancels",
    ),
    (
        "status.choose_report",
        "Click a column to open a position · Esc returns to the board",
    ),
    (
        "status.choose_home",
        "Open a PGN or an exported SVG · Esc returns to the board",
    ),
    (
        "status.settings",
        "Settings last for this session · Esc returns to the board",
    ),
    (
        "status.split_board",
        "Click the second board to swap sides · Join hides it without closing its tab",
    ),
    (
        "status.board",
        "Type a move (e2e4) and press Enter · Tab for comments · Save As creates a new file",
    ),
    (
        "status.move_input",
        "Move: {input} · Enter to play · Esc to cancel",
    ),
    // Transient status messages.
    ("message.starting_analysis", "Starting analysis…"),
    ("message.best_move", "Best move: {mv}"),
    (
        "message.engine_selection_cancelled",
        "Engine selection cancelled because the active game changed.",
    ),
    ("message.reading_file", "Reading file…"),
    ("message.no_file_open", "No file open"),
    (
        "message.wait_export",
        "Wait for the export to finish before closing.",
    ),
    ("message.choose_filename", "Choose a new file name…"),
    ("message.position_copied_fen", "Position copied as FEN."),
    (
        "message.copy_valid_fen",
        "Copy a valid FEN to the clipboard first.",
    ),
    ("message.exported", "Exported {path}"),
    ("message.export_failed", "Export failed: {error}"),
    // Dialogs.
    ("dialog.pick_engine_title", "Run trusted UCI executable"),
    ("dialog.pick_file_title", "Open PGN or position SVG"),
    (
        "dialog.close_all_title",
        "Close all games and discard unsaved changes?",
    ),
    (
        "dialog.close_tab_title",
        "Discard unsaved changes to this game?",
    ),
    (
        "dialog.close_detail",
        "Cancel to return to the board and use Save As.",
    ),
    ("dialog.cancel", "Cancel"),
    ("dialog.discard", "Discard"),
    // Report page.
    ("report.title", "Game report"),
    ("report.vs", "vs {black}"),
    ("report.result", "Result {result}"),
    ("report.moves", "Moves"),
    (
        "report.moves_summary",
        "{plies} plies · {full_moves} full moves",
    ),
    ("report.evaluated_positions", "Evaluated positions"),
    ("report.final_eval", "Final eval"),
    ("report.average_eval", "Average eval"),
    ("report.biggest_swing", "Biggest swing"),
    ("report.blunders", "Blunders ≥ 1.50"),
    ("report.blunders_value", "{total} (W {white} · B {black})"),
    ("report.evaluation_plot", "Evaluation plot"),
    (
        "report.plot_legend",
        "White perspective · ±{limit} pawns · click a column to open the position",
    ),
    (
        "report.no_evaluations",
        "No evaluations yet — evaluate the main line or add [%eval ...] PGN comments.",
    ),
    ("report.start", "Start"),
    ("report.no_value", "—"),
    // Setup page.
    ("setup.valid_position", "Valid position"),
    ("setup.pieces", "Pieces"),
    ("setup.erase", "Erase"),
    ("setup.clear", "Clear"),
    ("setup.reset", "Reset"),
    ("setup.side_to_move", "Side to move"),
    ("setup.white", "White"),
    ("setup.black", "Black"),
    ("setup.castling_rights", "Castling rights"),
    ("setup.white_oo", "White O-O"),
    ("setup.white_ooo", "White O-O-O"),
    ("setup.black_oo", "Black O-O"),
    ("setup.black_ooo", "Black O-O-O"),
    ("setup.apply_position", "Apply position"),
    // Shell, panels, home and settings layout.
    ("layout.board", "Board"),
    ("layout.close_tab", "Close tab"),
    ("layout.engine", "Engine"),
    ("layout.analysis", "Analysis"),
    ("layout.annotate", "Annotate"),
    ("layout.info", "Info"),
    ("layout.copy_fen", "Copy FEN"),
    ("layout.go_start", "Go to start"),
    ("layout.go_end", "Go to end"),
    ("layout.white_elo", "White Elo"),
    ("layout.black_elo", "Black Elo"),
    ("layout.event", "Event"),
    ("layout.date", "Date"),
    ("layout.round", "Round"),
    ("layout.keybinds", "Keybinds"),
    (
        "layout.engine_intro",
        "Select a trusted local UCI engine and PV lines",
    ),
    (
        "layout.engine_row",
        "Run a trusted local UCI executable on this tab",
    ),
    (
        "layout.pv_lines_row",
        "Principal variations requested per search",
    ),
    (
        "layout.engine_library_row",
        "Saved engines available for this tab",
    ),
    ("layout.board_intro", "Choose the analysis board palette"),
    (
        "layout.board_colors_row",
        "Colors used for the analysis board",
    ),
    ("layout.language_intro", "Choose the interface language"),
    ("layout.language_row", "Interface language for this window"),
    (
        "layout.keybinds_intro",
        "View and change keyboard shortcuts",
    ),
    ("layout.files_session", "Files opened in this session"),
    ("layout.no_recent", "No recent files yet"),
    ("layout.analysis_board", "Analysis Board"),
    (
        "layout.analysis_board_desc",
        "Create a new game and analyze positions",
    ),
    ("layout.import_game", "Import Game"),
    (
        "layout.import_game_desc",
        "Open a PGN file or exported board image",
    ),
    ("layout.board_setup", "Board Setup"),
    (
        "layout.board_setup_desc",
        "Edit a position or start from a clipboard FEN",
    ),
    // Visual parity / board settings (native preview).
    ("common.search", "Search"),
    ("settings.search_label", "Search settings"),
    ("settings.no_results", "No settings found for \"{query}\""),
    ("settings.move_notation", "Move Notation"),
    (
        "settings.move_notation_desc",
        "Choose how to display pieces in notation",
    ),
    ("settings.notation_symbols", "Symbols"),
    ("settings.notation_letters", "Letters"),
    ("settings.piece_set", "Piece set"),
    ("settings.piece_set_desc", "Pieces used on the board"),
    ("settings.gray", "Gray"),
    ("settings.sage", "Sage"),
    ("settings.walnut", "Walnut"),
    ("settings.blue", "Blue"),
    ("settings.staunty", "Staunty"),
    ("settings.cburnett", "Cburnett"),
    ("settings.move_highlight", "Move Highlight"),
    (
        "settings.move_highlight_desc",
        "Highlight the last move on the board",
    ),
    ("settings.show_dests", "Piece Destinations"),
    (
        "settings.show_dests_desc",
        "Show legal moves for the selected piece",
    ),
    ("common.on", "On"),
    ("common.off", "Off"),
    ("result.white_wins", "White wins"),
    ("result.black_wins", "Black wins"),
    ("result.draw", "Draw"),
    ("settings.board_colors", "Board colors"),
    (
        "settings.board_desc",
        "Customize the analysis board and game controls",
    ),
    // Play page.
    ("play.chess", "Play Chess"),
    ("play.button", "Play"),
    ("play.play_desc", "Play against an engine or a friend"),
    ("play.abandonment", "Abandonment"),
    ("play.abort", "Abort"),
    ("play.accept_draw", "Accept draw"),
    ("play.analyze", "Analyze"),
    ("play.black_clock", "Black clock"),
    ("play.black_to_move", "Black to move"),
    ("play.white_to_move", "White to move"),
    ("play.checkmate", "Checkmate"),
    ("play.choose_engine", "Choose an engine"),
    ("play.choose_book", "Choose an opening book"),
    ("play.choose_book_file", "Choose an opening book file"),
    ("play.choose_book_ellipsis", "Choose an opening book…"),
    ("play.choose_book_button", "Choose book…"),
    ("play.decline", "Decline"),
    ("play.depth", "Depth"),
    ("play.nodes", "Nodes"),
    ("play.time", "Time"),
    ("play.draw_agreement", "Draw agreement"),
    ("play.enable_book", "Enable opening book"),
    ("play.engine_logs", "Engine logs"),
    ("play.start_failed", "Failed to start game"),
    ("play.fifty_move", "Fifty-move rule"),
    ("play.gui", "GUI"),
    ("play.game_aborted", "Game aborted"),
    ("play.game_over", "Game over"),
    ("play.human", "Human"),
    ("play.increment_s", "Increment (s)"),
    ("play.insufficient_material", "Insufficient material"),
    ("play.invalid_engine_setting", "Invalid engine setting"),
    ("play.invalid_start", "Invalid starting position"),
    ("play.invalid_time", "Invalid time control"),
    ("play.live_game", "Live game"),
    ("play.logs", "Logs"),
    ("play.max_plies", "Max plies"),
    ("play.minutes", "Minutes"),
    ("play.move_rejected", "Move rejected"),
    ("play.moves_count", "Moves:"),
    ("play.new_game", "New game"),
    ("play.no_engine_logs", "No engine logs yet"),
    ("play.no_engines", "No engines saved"),
    ("play.no_moves", "No moves yet"),
    ("play.offer_draw", "Offer draw"),
    ("play.player", "Player"),
    ("play.player1_increment", "Player 1 increment seconds"),
    ("play.player1_minutes", "Player 1 minutes"),
    ("play.player1_go", "Player 1 engine setting"),
    ("play.player2_increment", "Player 2 increment seconds"),
    ("play.player2_minutes", "Player 2 minutes"),
    ("play.player2_go", "Player 2 engine setting"),
    ("play.polyglot_max", "Polyglot max plies"),
    ("play.premove_queued", "Premove queued:"),
    ("play.premove", "Premove:"),
    ("play.random", "Random"),
    ("play.refresh", "Refresh"),
    ("play.resign", "Resign"),
    ("play.resignation", "Resignation"),
    ("play.same_as_player1", "Same as player 1"),
    ("play.same_time", "Same time control"),
    ("play.seconds", "Seconds"),
    ("play.stalemate", "Stalemate"),
    ("play.standard", "Standard"),
    (
        "play.start_hint",
        "Start a game to see the moves and clocks.",
    ),
    ("play.start_game", "Start game"),
    ("play.start_playing", "Start playing"),
    ("play.starting_fen", "Starting FEN"),
    ("play.starting_position_fen", "Starting position FEN"),
    ("play.starting_game", "Starting game…"),
    ("play.starting_position", "Starting position"),
    ("play.swap_sides", "Swap sides"),
    ("play.take_back", "Take back"),
    ("play.threefold", "Threefold repetition"),
    ("play.time_ms", "Time (ms)"),
    ("play.timeout", "Timeout"),
    ("play.unlimited", "Unlimited"),
    ("play.value", "Value"),
    ("play.white_clock", "White clock"),
    // Puzzles page.
    ("puzzles.accuracy", "Accuracy"),
    ("puzzles.add_db", "Add database…"),
    ("puzzles.all_themes", "All themes"),
    ("puzzles.apply", "Apply"),
    (
        "puzzles.confirm_delete",
        "Are you sure you want to delete this puzzle database?",
    ),
    ("puzzles.auto_advance", "Auto-advance on solve"),
    ("puzzles.auto_increase", "Auto-increase difficulty"),
    ("puzzles.avg_time", "Avg Time"),
    ("puzzles.clear_session", "Clear Session"),
    ("puzzles.correct", "Correct!"),
    ("puzzles.picker_error", "Could not open file picker"),
    ("puzzles.delete", "Delete"),
    ("puzzles.delete_db_title", "Delete Puzzle Database"),
    ("puzzles.delete_db", "Delete database"),
    ("puzzles.get_hint", "Get a Hint"),
    ("puzzles.hide_rating", "Hide Rating"),
    ("puzzles.hide_until_solved", "Hide until solved"),
    ("puzzles.history", "History"),
    ("puzzles.illegal_move", "Illegal move"),
    ("puzzles.incorrect", "Incorrect"),
    ("puzzles.invalid_range", "Invalid rating range"),
    ("puzzles.jump", "Jump to next puzzle immediately"),
    ("puzzles.max", "Max"),
    ("puzzles.max_rating", "Maximum rating"),
    ("puzzles.min", "Min"),
    ("puzzles.min_rating", "Minimum rating"),
    ("puzzles.new_puzzle", "New puzzle"),
    ("puzzles.no_databases", "No puzzle databases yet"),
    ("puzzles.no_matches", "No puzzles match the current filter."),
    ("puzzles.no_puzzles", "No puzzles yet"),
    ("puzzles.open_db", "Open puzzle database"),
    ("puzzles.progressive", "Progressive"),
    ("puzzles.database_outdated", "Puzzle database outdated"),
    ("puzzles.error", "Puzzle error"),
    ("puzzles.session_invalid", "Puzzle session invalid"),
    ("puzzles.settings", "Puzzle settings"),
    ("puzzles.settings_invalid", "Puzzle settings invalid"),
    ("puzzles.storage_error", "Puzzle storage error"),
    ("puzzles.puzzles", "Puzzles"),
    (
        "puzzles.hint_status",
        "Puzzles: click or drag a move · Get a Hint or View Solution · Esc clears the selection",
    ),
    ("puzzles.rating", "Rating"),
    ("puzzles.rating_range", "Rating Range"),
    ("puzzles.replay", "Replay"),
    ("puzzles.select_database", "Select a database"),
    (
        "puzzles.select_database_load",
        "Select a database and load a puzzle.",
    ),
    ("puzzles.show_time", "Show time spent & average time spent"),
    ("puzzles.solution", "Solution"),
    ("puzzles.streak", "Streak"),
    ("puzzles.theme", "Theme"),
    (
        "puzzles.legacy_format",
        "This puzzle database uses the old SQLite format.",
    ),
    ("puzzles.track_time", "Track Time"),
    ("puzzles.train", "Train"),
    ("puzzles.train_desc", "Train your chess skills"),
    ("puzzles.view_solution", "View Solution"),
    // Board accessibility.
    ("play.square", "Square"),
];

const DE: &[(&str, &str)] = &[
    ("toolbar.home", "Start"),
    ("toolbar.new", "Neu"),
    ("toolbar.open", "Öffnen"),
    ("toolbar.save_as", "Speichern unter"),
    ("toolbar.setup", "Aufstellung"),
    ("toolbar.report", "Bericht"),
    ("toolbar.join", "Zusammenführen"),
    ("toolbar.split", "Teilen"),
    ("toolbar.undo", "Rückgängig"),
    ("toolbar.redo", "Wiederholen"),
    ("toolbar.back", "←"),
    ("toolbar.forward", "→"),
    ("toolbar.flip", "Drehen"),
    ("toolbar.stop", "Stopp"),
    ("toolbar.engine", "Engine…"),
    ("toolbar.settings", "Einstellungen"),
    ("toolbar.move_tab_left", "‹"),
    ("toolbar.move_tab_right", "›"),
    ("toolbar.close", "Schließen"),
    ("toolbar.promote", "Befördern"),
    ("toolbar.delete_line", "Linie löschen"),
    ("toolbar.copy_fen", "FEN"),
    ("toolbar.export_svg", "SVG"),
    ("toolbar.clear_marks", "Markierungen löschen"),
    ("main.starting_position", "Grundstellung"),
    ("main.games", "Partien ({games})"),
    ("main.moves_variations", "Züge & Varianten"),
    ("main.comment", "Kommentar"),
    ("main.promote_to", "Befördern zu"),
    ("piece.queen", "Dame"),
    ("piece.rook", "Turm"),
    ("piece.bishop", "Läufer"),
    ("piece.knight", "Springer"),
    ("main.new_from_clipboard_fen", "Neu aus FEN-Zwischenablage"),
    ("main.choose_engine", "Engine wählen…"),
    ("main.pv_lines", "PV-Linien"),
    (
        "main.recent_files",
        "Zuletzt verwendete Dateien · diese Sitzung",
    ),
    (
        "main.recent_engines",
        "Zuletzt verwendete Engines · auswählen, um in diesem Tab zu starten",
    ),
    (
        "status.choose_setup",
        "Figur wählen und Feld anklicken · Übernehmen öffnet neuen Tab · Esc bricht ab",
    ),
    (
        "status.choose_report",
        "Spalte anklicken, um eine Stellung zu öffnen · Esc kehrt zum Brett zurück",
    ),
    (
        "status.choose_home",
        "PGN oder exportiertes SVG öffnen · Esc kehrt zum Brett zurück",
    ),
    (
        "status.settings",
        "Einstellungen gelten für diese Sitzung · Esc kehrt zum Brett zurück",
    ),
    (
        "status.split_board",
        "Zweites Brett anklicken, um die Seiten zu tauschen · Zusammenführen blendet es aus, ohne den Tab zu schließen",
    ),
    (
        "status.board",
        "Zug eingeben (e2e4) und Enter drücken · Tab für Kommentare · Speichern unter erstellt eine neue Datei",
    ),
    (
        "status.move_input",
        "Zug: {input} · Enter zum Spielen · Esc zum Abbrechen",
    ),
    ("message.starting_analysis", "Analyse wird gestartet…"),
    ("message.best_move", "Bester Zug: {mv}"),
    (
        "message.engine_selection_cancelled",
        "Engine-Auswahl abgebrochen, da sich die aktive Partie geändert hat.",
    ),
    ("message.reading_file", "Datei wird gelesen…"),
    ("message.no_file_open", "Keine Datei geöffnet"),
    (
        "message.wait_export",
        "Warte auf das Ende des Exports, bevor geschlossen wird.",
    ),
    ("message.choose_filename", "Neuen Dateinamen wählen…"),
    ("message.position_copied_fen", "Stellung als FEN kopiert."),
    (
        "message.copy_valid_fen",
        "Kopiere zuerst ein gültiges FEN in die Zwischenablage.",
    ),
    ("message.exported", "Exportiert: {path}"),
    ("message.export_failed", "Export fehlgeschlagen: {error}"),
    (
        "dialog.pick_engine_title",
        "Vertrauenswürdige UCI-Anwendung ausführen",
    ),
    ("dialog.pick_file_title", "PGN oder Stellungs-SVG öffnen"),
    (
        "dialog.close_all_title",
        "Alle Partien schließen und ungespeicherte Änderungen verwerfen?",
    ),
    (
        "dialog.close_tab_title",
        "Ungespeicherte Änderungen an dieser Partie verwerfen?",
    ),
    (
        "dialog.close_detail",
        "Abbrechen, um zum Brett zurückzukehren und Speichern unter zu verwenden.",
    ),
    ("dialog.cancel", "Abbrechen"),
    ("dialog.discard", "Verwerfen"),
    ("report.title", "Partiebericht"),
    ("report.vs", "gegen {black}"),
    ("report.result", "Ergebnis {result}"),
    ("report.moves", "Züge"),
    (
        "report.moves_summary",
        "{plies} Halbzüge · {full_moves} volle Züge",
    ),
    ("report.evaluated_positions", "Bewertete Stellungen"),
    ("report.final_eval", "Endbewertung"),
    ("report.average_eval", "Durchschnittsbewertung"),
    ("report.biggest_swing", "Größte Schwankung"),
    ("report.blunders", "Grobe Fehler ≥ 1,50"),
    ("report.blunders_value", "{total} (W {white} · S {black})"),
    ("report.evaluation_plot", "Bewertungsdiagramm"),
    (
        "report.plot_legend",
        "Weiß-Perspektive · ±{limit} Bauern · Spalte anklicken, um die Stellung zu öffnen",
    ),
    (
        "report.no_evaluations",
        "Noch keine Bewertungen — bewerte die Hauptvariante oder füge [%eval ...]-PGN-Kommentare hinzu.",
    ),
    ("report.start", "Start"),
    ("report.no_value", "—"),
    ("setup.valid_position", "Gültige Stellung"),
    ("setup.pieces", "Figuren"),
    ("setup.erase", "Radieren"),
    ("setup.clear", "Leeren"),
    ("setup.reset", "Zurücksetzen"),
    ("setup.side_to_move", "Am Zug"),
    ("setup.white", "Weiß"),
    ("setup.black", "Schwarz"),
    ("setup.castling_rights", "Rochaderechte"),
    ("setup.white_oo", "Weiß O-O"),
    ("setup.white_ooo", "Weiß O-O-O"),
    ("setup.black_oo", "Schwarz O-O"),
    ("setup.black_ooo", "Schwarz O-O-O"),
    ("setup.apply_position", "Stellung übernehmen"),
    ("layout.board", "Brett"),
    ("layout.close_tab", "Tab schließen"),
    ("layout.engine", "Engine"),
    ("layout.analysis", "Analyse"),
    ("layout.annotate", "Annotieren"),
    ("layout.info", "Info"),
    ("layout.copy_fen", "FEN kopieren"),
    ("layout.go_start", "Zum Anfang"),
    ("layout.go_end", "Zum Ende"),
    ("layout.white_elo", "Weiß-Elo"),
    ("layout.black_elo", "Schwarz-Elo"),
    ("layout.event", "Ereignis"),
    ("layout.date", "Datum"),
    ("layout.round", "Runde"),
    ("layout.keybinds", "Tastenbelegung"),
    (
        "layout.engine_intro",
        "Vertrauenswürdige lokale UCI-Engine und PV-Linien wählen",
    ),
    (
        "layout.engine_row",
        "Vertrauenswürdige lokale UCI-Anwendung in diesem Tab ausführen",
    ),
    ("layout.pv_lines_row", "Hauptvarianten pro Suche"),
    (
        "layout.engine_library_row",
        "Gespeicherte Engines für diesen Tab",
    ),
    ("layout.board_intro", "Farben des Analysebretts wählen"),
    ("layout.board_colors_row", "Farben des Analysebretts"),
    ("layout.language_intro", "Sprache der Oberfläche wählen"),
    (
        "layout.language_row",
        "Sprache der Oberfläche für dieses Fenster",
    ),
    ("layout.keybinds_intro", "Tastenkürzel anzeigen und ändern"),
    (
        "layout.files_session",
        "In dieser Sitzung geöffnete Dateien",
    ),
    ("layout.no_recent", "Noch keine zuletzt verwendeten Dateien"),
    ("layout.analysis_board", "Analysebrett"),
    (
        "layout.analysis_board_desc",
        "Neue Partie erstellen und Stellungen analysieren",
    ),
    ("layout.import_game", "Partie importieren"),
    (
        "layout.import_game_desc",
        "PGN-Datei oder exportiertes Brettbild öffnen",
    ),
    ("layout.board_setup", "Brettaufstellung"),
    (
        "layout.board_setup_desc",
        "Stellung bearbeiten oder mit einem FEN aus der Zwischenablage starten",
    ),
    ("common.search", "Suchen"),
    ("settings.search_label", "Einstellungen durchsuchen"),
    (
        "settings.no_results",
        "Keine Einstellungen für \"{query}\" gefunden",
    ),
    ("settings.move_notation", "Zugnotation"),
    (
        "settings.move_notation_desc",
        "Darstellung der Figuren in der Notation wählen",
    ),
    ("settings.notation_symbols", "Symbole"),
    ("settings.notation_letters", "Buchstaben"),
    ("settings.piece_set", "Figurensatz"),
    ("settings.piece_set_desc", "Figuren auf dem Spielfeld"),
    ("settings.gray", "Grau"),
    ("settings.sage", "Salbei"),
    ("settings.walnut", "Walnuss"),
    ("settings.blue", "Blau"),
    ("settings.staunty", "Staunty"),
    ("settings.cburnett", "Cburnett"),
    ("settings.move_highlight", "Zughighlight"),
    (
        "settings.move_highlight_desc",
        "Letzten Zug auf dem Brett hervorheben",
    ),
    ("settings.show_dests", "Zielfelder"),
    (
        "settings.show_dests_desc",
        "Mögliche Züge der ausgewählten Figur anzeigen",
    ),
    ("common.on", "Ein"),
    ("common.off", "Aus"),
    ("result.white_wins", "Weiß gewinnt"),
    ("result.black_wins", "Schwarz gewinnt"),
    ("result.draw", "Remis"),
    ("settings.board_colors", "Brettfarben"),
    (
        "settings.board_desc",
        "Analysebrett und Spielsteuerung anpassen",
    ),
    // Play page.
    ("play.chess", "Play Chess"),
    ("play.button", "Play"),
    ("play.play_desc", "Play against an engine or a friend"),
    ("play.abandonment", "Abandonment"),
    ("play.abort", "Abort"),
    ("play.accept_draw", "Accept draw"),
    ("play.analyze", "Analyze"),
    ("play.black_clock", "Black clock"),
    ("play.black_to_move", "Black to move"),
    ("play.white_to_move", "White to move"),
    ("play.checkmate", "Checkmate"),
    ("play.choose_engine", "Choose an engine"),
    ("play.choose_book", "Choose an opening book"),
    ("play.choose_book_file", "Choose an opening book file"),
    ("play.choose_book_ellipsis", "Choose an opening book…"),
    ("play.choose_book_button", "Choose book…"),
    ("play.decline", "Decline"),
    ("play.depth", "Depth"),
    ("play.nodes", "Nodes"),
    ("play.time", "Time"),
    ("play.draw_agreement", "Draw agreement"),
    ("play.enable_book", "Enable opening book"),
    ("play.engine_logs", "Engine logs"),
    ("play.start_failed", "Failed to start game"),
    ("play.fifty_move", "Fifty-move rule"),
    ("play.gui", "GUI"),
    ("play.game_aborted", "Game aborted"),
    ("play.game_over", "Game over"),
    ("play.human", "Human"),
    ("play.increment_s", "Increment (s)"),
    ("play.insufficient_material", "Insufficient material"),
    ("play.invalid_engine_setting", "Invalid engine setting"),
    ("play.invalid_start", "Invalid starting position"),
    ("play.invalid_time", "Invalid time control"),
    ("play.live_game", "Live game"),
    ("play.logs", "Logs"),
    ("play.max_plies", "Max plies"),
    ("play.minutes", "Minutes"),
    ("play.move_rejected", "Move rejected"),
    ("play.moves_count", "Moves:"),
    ("play.new_game", "New game"),
    ("play.no_engine_logs", "No engine logs yet"),
    ("play.no_engines", "No engines saved"),
    ("play.no_moves", "No moves yet"),
    ("play.offer_draw", "Offer draw"),
    ("play.player", "Player"),
    ("play.player1_increment", "Player 1 increment seconds"),
    ("play.player1_minutes", "Player 1 minutes"),
    ("play.player1_go", "Player 1 engine setting"),
    ("play.player2_increment", "Player 2 increment seconds"),
    ("play.player2_minutes", "Player 2 minutes"),
    ("play.player2_go", "Player 2 engine setting"),
    ("play.polyglot_max", "Polyglot max plies"),
    ("play.premove_queued", "Premove queued:"),
    ("play.premove", "Premove:"),
    ("play.random", "Random"),
    ("play.refresh", "Refresh"),
    ("play.resign", "Resign"),
    ("play.resignation", "Resignation"),
    ("play.same_as_player1", "Same as player 1"),
    ("play.same_time", "Same time control"),
    ("play.seconds", "Seconds"),
    ("play.stalemate", "Stalemate"),
    ("play.standard", "Standard"),
    (
        "play.start_hint",
        "Start a game to see the moves and clocks.",
    ),
    ("play.start_game", "Start game"),
    ("play.start_playing", "Start playing"),
    ("play.starting_fen", "Starting FEN"),
    ("play.starting_position_fen", "Starting position FEN"),
    ("play.starting_game", "Starting game…"),
    ("play.starting_position", "Starting position"),
    ("play.swap_sides", "Swap sides"),
    ("play.take_back", "Take back"),
    ("play.threefold", "Threefold repetition"),
    ("play.time_ms", "Time (ms)"),
    ("play.timeout", "Timeout"),
    ("play.unlimited", "Unlimited"),
    ("play.value", "Value"),
    ("play.white_clock", "White clock"),
    // Puzzles page.
    ("puzzles.accuracy", "Genauigkeit"),
    ("puzzles.add_db", "Datenbank hinzufügen…"),
    ("puzzles.all_themes", "Alle Themen"),
    ("puzzles.apply", "Anwenden"),
    (
        "puzzles.confirm_delete",
        "Möchtest du diese Puzzle-Datenbank wirklich löschen?",
    ),
    ("puzzles.auto_advance", "Nach dem Lösen automatisch weiter"),
    ("puzzles.auto_increase", "Schwierigkeit automatisch erhöhen"),
    ("puzzles.avg_time", "Ø-Zeit"),
    ("puzzles.clear_session", "Sitzung leeren"),
    ("puzzles.correct", "Richtig!"),
    (
        "puzzles.picker_error",
        "Dateiauswahl konnte nicht geöffnet werden",
    ),
    ("puzzles.delete", "Löschen"),
    ("puzzles.delete_db_title", "Puzzle-Datenbank löschen"),
    ("puzzles.delete_db", "Datenbank löschen"),
    ("puzzles.get_hint", "Hinweis erhalten"),
    ("puzzles.hide_rating", "Bewertung ausblenden"),
    ("puzzles.hide_until_solved", "Bis zur Lösung ausblenden"),
    ("puzzles.history", "Verlauf"),
    ("puzzles.illegal_move", "Ungültiger Zug"),
    ("puzzles.incorrect", "Falsch"),
    ("puzzles.invalid_range", "Ungültiger Bewertungsbereich"),
    ("puzzles.jump", "Sofort zum nächsten Puzzle springen"),
    ("puzzles.max", "Max"),
    ("puzzles.max_rating", "Maximale Bewertung"),
    ("puzzles.min", "Min"),
    ("puzzles.min_rating", "Minimale Bewertung"),
    ("puzzles.new_puzzle", "Neues Puzzle"),
    ("puzzles.no_databases", "Noch keine Puzzle-Datenbanken"),
    (
        "puzzles.no_matches",
        "Keine Puzzles passen zum aktuellen Filter.",
    ),
    ("puzzles.no_puzzles", "Noch keine Puzzles"),
    ("puzzles.open_db", "Puzzle-Datenbank öffnen"),
    ("puzzles.progressive", "Progressiv"),
    ("puzzles.database_outdated", "Puzzle-Datenbank veraltet"),
    ("puzzles.error", "Puzzle-Fehler"),
    ("puzzles.session_invalid", "Puzzle-Sitzung ungültig"),
    ("puzzles.settings", "Puzzle-Einstellungen"),
    ("puzzles.settings_invalid", "Puzzle-Einstellungen ungültig"),
    (
        "puzzles.storage_error",
        "Fehler beim Speichern der Puzzle-Daten",
    ),
    ("puzzles.puzzles", "Puzzles"),
    (
        "puzzles.hint_status",
        "Puzzles: klicken oder ziehen · Hinweis oder Lösung anzeigen · Esc hebt die Auswahl auf",
    ),
    ("puzzles.rating", "Bewertung"),
    ("puzzles.rating_range", "Bewertungsbereich"),
    ("puzzles.replay", "Erneut versuchen"),
    ("puzzles.select_database", "Datenbank wählen"),
    (
        "puzzles.select_database_load",
        "Wähle eine Datenbank und lade ein Puzzle.",
    ),
    (
        "puzzles.show_time",
        "Zeit und durchschnittliche Zeit anzeigen",
    ),
    ("puzzles.solution", "Lösung"),
    ("puzzles.streak", "Serie"),
    ("puzzles.theme", "Thema"),
    (
        "puzzles.legacy_format",
        "Diese Puzzle-Datenbank verwendet das alte SQLite-Format.",
    ),
    ("puzzles.track_time", "Zeit erfassen"),
    ("puzzles.train", "Trainieren"),
    ("puzzles.train_desc", "Trainiere deine Schachfähigkeiten"),
    ("puzzles.view_solution", "Lösung anzeigen"),
    // Board accessibility.
    ("play.square", "Feld"),
];

const FR: &[(&str, &str)] = &[
    ("toolbar.home", "Accueil"),
    ("toolbar.new", "Nouveau"),
    ("toolbar.open", "Ouvrir"),
    ("toolbar.save_as", "Enregistrer sous"),
    ("toolbar.setup", "Configuration"),
    ("toolbar.report", "Rapport"),
    ("toolbar.join", "Fusionner"),
    ("toolbar.split", "Diviser"),
    ("toolbar.undo", "Annuler"),
    ("toolbar.redo", "Rétablir"),
    ("toolbar.back", "←"),
    ("toolbar.forward", "→"),
    ("toolbar.flip", "Retourner"),
    ("toolbar.stop", "Arrêter"),
    ("toolbar.engine", "Moteur…"),
    ("toolbar.settings", "Paramètres"),
    ("toolbar.move_tab_left", "‹"),
    ("toolbar.move_tab_right", "›"),
    ("toolbar.close", "Fermer"),
    ("toolbar.promote", "Promouvoir"),
    ("toolbar.delete_line", "Supprimer la ligne"),
    ("toolbar.copy_fen", "FEN"),
    ("toolbar.export_svg", "SVG"),
    ("toolbar.clear_marks", "Effacer les marques"),
    ("main.starting_position", "Position initiale"),
    ("main.games", "Parties ({games})"),
    ("main.moves_variations", "Coups et variantes"),
    ("main.comment", "Commentaire"),
    ("main.promote_to", "Promouvoir en"),
    ("piece.queen", "Dame"),
    ("piece.rook", "Tour"),
    ("piece.bishop", "Fou"),
    ("piece.knight", "Cavalier"),
    (
        "main.new_from_clipboard_fen",
        "Nouveau depuis un FEN du presse-papiers",
    ),
    ("main.choose_engine", "Choisir un moteur…"),
    ("main.pv_lines", "Lignes PV"),
    ("main.recent_files", "Fichiers récents · cette session"),
    (
        "main.recent_engines",
        "Moteurs récents · sélectionner pour l’utiliser dans cet onglet",
    ),
    (
        "status.choose_setup",
        "Choisissez une pièce puis une case · Appliquer ouvre un nouvel onglet · Échap annule",
    ),
    (
        "status.choose_report",
        "Cliquez une colonne pour ouvrir une position · Échap revient à l’échiquier",
    ),
    (
        "status.choose_home",
        "Ouvrir un PGN ou un SVG exporté · Échap revient à l’échiquier",
    ),
    (
        "status.settings",
        "Les paramètres valent pour cette session · Échap revient à l’échiquier",
    ),
    (
        "status.split_board",
        "Cliquez le second échiquier pour échanger les côtés · Fusionner le masque sans fermer son onglet",
    ),
    (
        "status.board",
        "Tapez un coup (e2e4) puis Entrée · Tab pour les commentaires · Enregistrer sous crée un fichier",
    ),
    (
        "status.move_input",
        "Coup : {input} · Entrée pour jouer · Échap pour annuler",
    ),
    ("message.starting_analysis", "Démarrage de l’analyse…"),
    ("message.best_move", "Meilleur coup : {mv}"),
    (
        "message.engine_selection_cancelled",
        "Sélection du moteur annulée car la partie active a changé.",
    ),
    ("message.reading_file", "Lecture du fichier…"),
    ("message.no_file_open", "Aucun fichier ouvert"),
    (
        "message.wait_export",
        "Attendez la fin de l’export avant de fermer.",
    ),
    (
        "message.choose_filename",
        "Choisissez un nouveau nom de fichier…",
    ),
    ("message.position_copied_fen", "Position copiée en FEN."),
    (
        "message.copy_valid_fen",
        "Copiez d’abord un FEN valide dans le presse-papiers.",
    ),
    ("message.exported", "Exporté : {path}"),
    ("message.export_failed", "Échec de l’export : {error}"),
    (
        "dialog.pick_engine_title",
        "Exécuter un moteur UCI de confiance",
    ),
    (
        "dialog.pick_file_title",
        "Ouvrir un PGN ou un SVG de position",
    ),
    (
        "dialog.close_all_title",
        "Fermer toutes les parties et abandonner les modifications non enregistrées ?",
    ),
    (
        "dialog.close_tab_title",
        "Abandonner les modifications non enregistrées de cette partie ?",
    ),
    (
        "dialog.close_detail",
        "Annuler pour revenir à l’échiquier et utiliser Enregistrer sous.",
    ),
    ("dialog.cancel", "Annuler"),
    ("dialog.discard", "Abandonner"),
    ("report.title", "Rapport de partie"),
    ("report.vs", "contre {black}"),
    ("report.result", "Résultat {result}"),
    ("report.moves", "Coups"),
    (
        "report.moves_summary",
        "{plies} demi-coups · {full_moves} coups complets",
    ),
    ("report.evaluated_positions", "Positions évaluées"),
    ("report.final_eval", "Évaluation finale"),
    ("report.average_eval", "Évaluation moyenne"),
    ("report.biggest_swing", "Plus forte variation"),
    ("report.blunders", "Gaffes ≥ 1,50"),
    ("report.blunders_value", "{total} (B {white} · N {black})"),
    ("report.evaluation_plot", "Graphique d’évaluation"),
    (
        "report.plot_legend",
        "Perspective des Blancs · ±{limit} pions · cliquez une colonne pour ouvrir la position",
    ),
    (
        "report.no_evaluations",
        "Aucune évaluation pour l’instant — évaluez la ligne principale ou ajoutez des commentaires PGN [%eval ...].",
    ),
    ("report.start", "Début"),
    ("report.no_value", "—"),
    ("setup.valid_position", "Position valide"),
    ("setup.pieces", "Pièces"),
    ("setup.erase", "Effacer"),
    ("setup.clear", "Vider"),
    ("setup.reset", "Réinitialiser"),
    ("setup.side_to_move", "Trait"),
    ("setup.white", "Blancs"),
    ("setup.black", "Noirs"),
    ("setup.castling_rights", "Droits de roque"),
    ("setup.white_oo", "Blancs O-O"),
    ("setup.white_ooo", "Blancs O-O-O"),
    ("setup.black_oo", "Noirs O-O"),
    ("setup.black_ooo", "Noirs O-O-O"),
    ("setup.apply_position", "Appliquer la position"),
    ("layout.board", "Échiquier"),
    ("layout.close_tab", "Fermer l’onglet"),
    ("layout.engine", "Moteur"),
    ("layout.analysis", "Analyse"),
    ("layout.annotate", "Annoter"),
    ("layout.info", "Infos"),
    ("layout.copy_fen", "Copier le FEN"),
    ("layout.go_start", "Au début"),
    ("layout.go_end", "À la fin"),
    ("layout.white_elo", "Elo Blancs"),
    ("layout.black_elo", "Elo Noirs"),
    ("layout.event", "Événement"),
    ("layout.date", "Date"),
    ("layout.round", "Ronde"),
    ("layout.keybinds", "Raccourcis"),
    (
        "layout.engine_intro",
        "Choisir un moteur UCI local de confiance et les lignes PV",
    ),
    (
        "layout.engine_row",
        "Exécuter un moteur UCI local de confiance dans cet onglet",
    ),
    (
        "layout.pv_lines_row",
        "Variantes principales demandées par recherche",
    ),
    (
        "layout.engine_library_row",
        "Moteurs enregistrés disponibles pour cet onglet",
    ),
    (
        "layout.board_intro",
        "Choisir la palette de l’échiquier d’analyse",
    ),
    (
        "layout.board_colors_row",
        "Couleurs de l’échiquier d’analyse",
    ),
    ("layout.language_intro", "Choisir la langue de l’interface"),
    (
        "layout.language_row",
        "Langue de l’interface pour cette fenêtre",
    ),
    (
        "layout.keybinds_intro",
        "Afficher et modifier les raccourcis clavier",
    ),
    (
        "layout.files_session",
        "Fichiers ouverts pendant cette session",
    ),
    ("layout.no_recent", "Aucun fichier récent pour l’instant"),
    ("layout.analysis_board", "Échiquier d’analyse"),
    (
        "layout.analysis_board_desc",
        "Créer une nouvelle partie et analyser des positions",
    ),
    ("layout.import_game", "Importer une partie"),
    (
        "layout.import_game_desc",
        "Ouvrir un PGN ou une image d’échiquier exportée",
    ),
    ("layout.board_setup", "Position de l’échiquier"),
    (
        "layout.board_setup_desc",
        "Modifier une position ou partir d’un FEN du presse-papiers",
    ),
    ("common.search", "Rechercher"),
    ("settings.search_label", "Rechercher dans les paramètres"),
    (
        "settings.no_results",
        "Aucun paramètre trouvé pour \"{query}\"",
    ),
    ("settings.move_notation", "Notation des coups"),
    (
        "settings.move_notation_desc",
        "Choisir comment afficher les pièces dans la notation",
    ),
    ("settings.notation_symbols", "Symboles"),
    ("settings.notation_letters", "Lettres"),
    ("settings.piece_set", "Jeu de pièces"),
    (
        "settings.piece_set_desc",
        "Pièces utilisées sur l’échiquier",
    ),
    ("settings.gray", "Gris"),
    ("settings.sage", "Sauge"),
    ("settings.walnut", "Noyer"),
    ("settings.blue", "Bleu"),
    ("settings.staunty", "Staunty"),
    ("settings.cburnett", "Cburnett"),
    ("settings.move_highlight", "Surlignage du coup"),
    (
        "settings.move_highlight_desc",
        "Surligner le dernier coup sur l’échiquier",
    ),
    ("settings.show_dests", "Destinations des pièces"),
    (
        "settings.show_dests_desc",
        "Afficher les coups légaux de la pièce sélectionnée",
    ),
    ("common.on", "Oui"),
    ("common.off", "Non"),
    ("result.white_wins", "Les blancs gagnent"),
    ("result.black_wins", "Les noirs gagnent"),
    ("result.draw", "Nulle"),
    ("settings.board_colors", "Couleurs de l’échiquier"),
    (
        "settings.board_desc",
        "Personnaliser l’échiquier d’analyse et les contrôles de jeu",
    ),
    // Play page.
    ("play.chess", "Schach spielen"),
    ("play.button", "Spielen"),
    (
        "play.play_desc",
        "Gegen eine Engine oder einen Freund spielen",
    ),
    ("play.abandonment", "Aufgabe"),
    ("play.abort", "Abbrechen"),
    ("play.accept_draw", "Remis annehmen"),
    ("play.analyze", "Analysieren"),
    ("play.black_clock", "Uhr Schwarz"),
    ("play.black_to_move", "Schwarz am Zug"),
    ("play.white_to_move", "Weiß am Zug"),
    ("play.checkmate", "Schachmatt"),
    ("play.choose_engine", "Engine wählen"),
    ("play.choose_book", "Eröffnungsbuch wählen"),
    ("play.choose_book_file", "Eröffnungsbuchdatei wählen"),
    ("play.choose_book_ellipsis", "Eröffnungsbuch wählen…"),
    ("play.choose_book_button", "Buch wählen…"),
    ("play.decline", "Ablehnen"),
    ("play.depth", "Tiefe"),
    ("play.nodes", "Knoten"),
    ("play.time", "Zeit"),
    ("play.draw_agreement", "Einigung auf Remis"),
    ("play.enable_book", "Eröffnungsbuch aktivieren"),
    ("play.engine_logs", "Engine-Protokolle"),
    ("play.start_failed", "Partie konnte nicht gestartet werden"),
    ("play.fifty_move", "50-Züge-Regel"),
    ("play.gui", "GUI"),
    ("play.game_aborted", "Partie abgebrochen"),
    ("play.game_over", "Partie beendet"),
    ("play.human", "Mensch"),
    ("play.increment_s", "Inkrement (s)"),
    ("play.insufficient_material", "Unzureichendes Material"),
    (
        "play.invalid_engine_setting",
        "Ungültige Engine-Einstellung",
    ),
    ("play.invalid_start", "Ungültige Ausgangsstellung"),
    ("play.invalid_time", "Ungültige Bedenkzeit"),
    ("play.live_game", "Live-Partie"),
    ("play.logs", "Protokolle"),
    ("play.max_plies", "Max. Halbzüge"),
    ("play.minutes", "Minuten"),
    ("play.move_rejected", "Zug abgelehnt"),
    ("play.moves_count", "Züge:"),
    ("play.new_game", "Neue Partie"),
    ("play.no_engine_logs", "Noch keine Engine-Protokolle"),
    ("play.no_engines", "Keine Engines gespeichert"),
    ("play.no_moves", "Noch keine Züge"),
    ("play.offer_draw", "Remis anbieten"),
    ("play.player", "Spieler"),
    ("play.player1_increment", "Inkrement Spieler 1 in Sekunden"),
    ("play.player1_minutes", "Minuten Spieler 1"),
    ("play.player1_go", "Engine-Einstellung Spieler 1"),
    ("play.player2_increment", "Inkrement Spieler 2 in Sekunden"),
    ("play.player2_minutes", "Minuten Spieler 2"),
    ("play.player2_go", "Engine-Einstellung Spieler 2"),
    ("play.polyglot_max", "Polyglot max. Halbzüge"),
    ("play.premove_queued", "Premove vorgemerkt:"),
    ("play.premove", "Premove:"),
    ("play.random", "Zufall"),
    ("play.refresh", "Aktualisieren"),
    ("play.resign", "Aufgeben"),
    ("play.resignation", "Aufgabe"),
    ("play.same_as_player1", "Wie Spieler 1"),
    ("play.same_time", "Gleiche Bedenkzeit"),
    ("play.seconds", "Sekunden"),
    ("play.stalemate", "Patt"),
    ("play.standard", "Standard"),
    (
        "play.start_hint",
        "Starte eine Partie, um Züge und Uhren zu sehen.",
    ),
    ("play.start_game", "Partie starten"),
    ("play.start_playing", "Spiel starten"),
    ("play.starting_fen", "Start-FEN"),
    ("play.starting_position_fen", "FEN der Ausgangsstellung"),
    ("play.starting_game", "Partie wird gestartet…"),
    ("play.starting_position", "Ausgangsstellung"),
    ("play.swap_sides", "Seiten tauschen"),
    ("play.take_back", "Zurücknehmen"),
    ("play.threefold", "Dreifache Stellungswiederholung"),
    ("play.time_ms", "Zeit (ms)"),
    ("play.timeout", "Zeitüberschreitung"),
    ("play.unlimited", "Unbegrenzt"),
    ("play.value", "Wert"),
    ("play.white_clock", "Uhr Weiß"),
    // Puzzles page.
    ("puzzles.accuracy", "Précision"),
    ("puzzles.add_db", "Ajouter une base…"),
    ("puzzles.all_themes", "Tous les thèmes"),
    ("puzzles.apply", "Appliquer"),
    (
        "puzzles.confirm_delete",
        "Voulez-vous vraiment supprimer cette base de puzzles ?",
    ),
    (
        "puzzles.auto_advance",
        "Passer automatiquement au suivant après résolution",
    ),
    (
        "puzzles.auto_increase",
        "Augmenter automatiquement la difficulté",
    ),
    ("puzzles.avg_time", "Temps moy."),
    ("puzzles.clear_session", "Effacer la session"),
    ("puzzles.correct", "Correct !"),
    (
        "puzzles.picker_error",
        "Impossible d’ouvrir le sélecteur de fichiers",
    ),
    ("puzzles.delete", "Supprimer"),
    ("puzzles.delete_db_title", "Supprimer la base de puzzles"),
    ("puzzles.delete_db", "Supprimer la base"),
    ("puzzles.get_hint", "Obtenir un indice"),
    ("puzzles.hide_rating", "Masquer la note"),
    ("puzzles.hide_until_solved", "Masquer jusqu’à résolution"),
    ("puzzles.history", "Historique"),
    ("puzzles.illegal_move", "Coup illégal"),
    ("puzzles.incorrect", "Incorrect"),
    ("puzzles.invalid_range", "Plage de notes invalide"),
    ("puzzles.jump", "Passer immédiatement au puzzle suivant"),
    ("puzzles.max", "Max"),
    ("puzzles.max_rating", "Note maximale"),
    ("puzzles.min", "Min"),
    ("puzzles.min_rating", "Note minimale"),
    ("puzzles.new_puzzle", "Nouveau puzzle"),
    ("puzzles.no_databases", "Aucune base de puzzles"),
    (
        "puzzles.no_matches",
        "Aucun puzzle ne correspond au filtre actuel.",
    ),
    ("puzzles.no_puzzles", "Aucun puzzle pour l’instant"),
    ("puzzles.open_db", "Ouvrir une base de puzzles"),
    ("puzzles.progressive", "Progressif"),
    ("puzzles.database_outdated", "Base de puzzles obsolète"),
    ("puzzles.error", "Erreur de puzzle"),
    ("puzzles.session_invalid", "Session de puzzles invalide"),
    ("puzzles.settings", "Paramètres des puzzles"),
    (
        "puzzles.settings_invalid",
        "Paramètres de puzzles invalides",
    ),
    ("puzzles.storage_error", "Erreur de stockage des puzzles"),
    ("puzzles.puzzles", "Puzzles"),
    (
        "puzzles.hint_status",
        "Puzzles : cliquez ou glissez un coup · Indice ou solution · Échap efface la sélection",
    ),
    ("puzzles.rating", "Note"),
    ("puzzles.rating_range", "Plage de notes"),
    ("puzzles.replay", "Rejouer"),
    ("puzzles.select_database", "Choisir une base"),
    (
        "puzzles.select_database_load",
        "Choisissez une base et chargez un puzzle.",
    ),
    (
        "puzzles.show_time",
        "Afficher le temps passé et le temps moyen",
    ),
    ("puzzles.solution", "Solution"),
    ("puzzles.streak", "Série"),
    ("puzzles.theme", "Thème"),
    (
        "puzzles.legacy_format",
        "Cette base de puzzles utilise l’ancien format SQLite.",
    ),
    ("puzzles.track_time", "Suivre le temps"),
    ("puzzles.train", "S'entraîner"),
    ("puzzles.train_desc", "Entraînez vos compétences aux échecs"),
    ("puzzles.view_solution", "Voir la solution"),
    // Board accessibility.
    ("play.square", "Case"),
];

fn lookup(table: &[(&'static str, &'static str)], key: &'static str) -> Option<&'static str> {
    table
        .iter()
        .find_map(|&(candidate, value)| (candidate == key).then_some(value))
}

fn language(locale: &str) -> &str {
    let end = locale.find(['-', '_']).unwrap_or(locale.len());
    &locale[..end]
}

/// Returns the translation for `key` in `locale`, falling back to English.
///
/// Locale matching is case-insensitive and accepts region variants such as
/// `de-DE` or `fr_FR`. Unknown keys are returned unchanged.
pub fn tr(locale: &str, key: &'static str) -> &'static str {
    let base = language(locale);
    let localized = if base.eq_ignore_ascii_case("de") {
        lookup(DE, key)
    } else if base.eq_ignore_ascii_case("fr") {
        lookup(FR, key)
    } else {
        None
    };
    localized.or_else(|| lookup(EN, key)).unwrap_or(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn placeholders(text: &str) -> BTreeSet<&str> {
        let mut found = BTreeSet::new();
        let mut rest = text;
        while let Some(start) = rest.find('{') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('}') else {
                break;
            };
            found.insert(&after[..end]);
            rest = &after[end + 1..];
        }
        found
    }

    fn table_map(table: &[(&'static str, &'static str)]) -> BTreeMap<&'static str, &'static str> {
        let mut map = BTreeMap::new();
        for &(key, value) in table {
            assert!(map.insert(key, value).is_none(), "duplicate key: {key}");
        }
        map
    }

    #[test]
    fn lists_expected_languages_with_english_first() {
        assert_eq!(LANGUAGES.len(), 3);
        assert_eq!(LANGUAGES[0].0, "en");
        assert_eq!(LANGUAGES[1].0, "de");
        assert_eq!(LANGUAGES[2].0, "fr");
        for (code, name) in LANGUAGES {
            assert!(!code.is_empty() && !name.is_empty());
        }
    }

    #[test]
    fn translates_each_language_and_region_variant() {
        assert_eq!(tr("en", "toolbar.settings"), "Settings");
        assert_eq!(tr("de", "toolbar.settings"), "Einstellungen");
        assert_eq!(tr("fr", "toolbar.settings"), "Paramètres");
        assert_eq!(tr("de-DE", "toolbar.settings"), "Einstellungen");
        assert_eq!(tr("fr_FR", "toolbar.settings"), "Paramètres");
        assert_eq!(tr("DE", "toolbar.settings"), "Einstellungen");
        assert_eq!(tr("fr-CA", "setup.pieces"), "Pièces");
    }

    #[test]
    fn falls_back_to_english_for_unknown_or_missing_locales() {
        assert_eq!(tr("es", "toolbar.settings"), "Settings");
        assert_eq!(tr("", "report.title"), "Game report");
        assert_eq!(tr("de", "missing.key"), "missing.key");
        assert_eq!(tr("xx", "missing.key"), "missing.key");
    }

    #[test]
    fn catalogs_have_matching_keys_and_placeholders() {
        let en = table_map(EN);
        let de = table_map(DE);
        let fr = table_map(FR);

        let en_keys: BTreeSet<_> = en.keys().copied().collect();
        let de_keys: BTreeSet<_> = de.keys().copied().collect();
        let fr_keys: BTreeSet<_> = fr.keys().copied().collect();
        assert_eq!(en_keys, de_keys, "German catalog keys differ from English");
        assert_eq!(en_keys, fr_keys, "French catalog keys differ from English");

        for (key, english) in &en {
            assert!(!key.is_empty());
            assert!(!english.is_empty(), "empty English value for {key}");
            assert!(!de[key].is_empty(), "empty German value for {key}");
            assert!(!fr[key].is_empty(), "empty French value for {key}");

            let expected = placeholders(english);
            assert_eq!(
                placeholders(de[key]),
                expected,
                "German placeholders differ for {key}"
            );
            assert_eq!(
                placeholders(fr[key]),
                expected,
                "French placeholders differ for {key}"
            );
        }
    }

    #[test]
    fn every_translation_lookup_returns_the_catalog_value() {
        for &(key, value) in EN {
            assert_eq!(tr("en", key), value);
        }
        for &(key, value) in DE {
            assert_eq!(tr("de", key), value);
        }
        for &(key, value) in FR {
            assert_eq!(tr("fr", key), value);
        }
    }
}
