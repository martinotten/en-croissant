macro_rules! shortcut {
    ($key:literal) => {
        if cfg!(target_os = "macos") {
            concat!("cmd-", $key)
        } else {
            concat!("ctrl-", $key)
        }
    };
}

mod autosave;
mod board;
mod board_images;
mod brand;
mod catalog;
mod collection;
mod comment;
mod data;
mod diagram;
mod document;
mod fide;
mod files;
mod fonts;
mod i18n;
mod image_export;
mod info;
mod instance;
mod key_actions;
mod launch;
mod layout;
mod layout_state;
mod logs;
mod menus;
mod navigation;
mod notation;
mod pages;
mod perf;
mod pieces;
mod play_preferences;
mod player_card;
mod practice_store;
mod preferences;
mod profile;
mod profile_files;
// Tests build it in both channels, or the CI, which tests the preview, would skip its tests.
#[cfg(any(gpui_channel_stable, test))]
mod profile_migration;
mod report;
mod resources;
mod review;
mod save;
mod session;
mod session_store;
mod setup;
mod shapes;
mod shell;
mod shortcuts;
mod sound;
mod split;
mod system;
mod tabs;
mod text_input;
mod theme;
mod ui;
mod updates;
mod vision_model;
mod vision_model_state;
mod vision_model_ui;
mod welcome;
mod window_state;

#[cfg(test)]
pub(crate) use pages::board::inline_moves;
#[cfg(test)]
pub(crate) use pages::board::player_label;
pub(crate) use pages::board::{player_parts, player_row};
pub(crate) use ui::button;

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum Page {
    Board,
    Play,
    Puzzles,
    Accounts,
    Engines,
    Databases,
    DatabaseView,
    Files,
    Home,
    Settings,
    Setup,
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum PanelTab {
    Analysis,
    Annotate,
    Info,
    Practice,
    Database,
    Moves,
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum SettingsSection {
    Board,
    Inputs,
    Anarchy,
    Appearance,
    Sound,
    Keybinds,
    Directories,
    Repertoire,
    Privacy,
    Engine,
    Data,
}

const SIDEBAR_WIDTH: f32 = 48.;

use board::{Pieces, index, position, square};
use collection::Collection;
use comment::Comment;
use document::Document;
use ec_domain::Tree;
use ec_services::Analysis;
#[allow(unused_imports)]
use gpui::{
    App, Bounds, Context, CursorStyle, Div, Entity, FocusHandle, MouseButton, PathPromptOptions,
    QuitMode, Task, Window, WindowBounds, WindowOptions, actions, div, img, prelude::*, px, rgb,
    size,
};
use i18n::text as t;
use launch::{LaunchAction, LaunchInbox, RawLaunch};
use preferences::Preferences;
use std::cell::RefCell;
use std::rc::Rc;
use std::{path::PathBuf, sync::Arc, time::Duration};

actions!(
    preview,
    [
        Back,
        Forward,
        Flip,
        Open,
        Start,
        Stop,
        New,
        Close,
        Save,
        SaveAs,
        Undo,
        Redo,
        Promote,
        DeleteMove,
        NextTab,
        PreviousTab,
        MoveLeft,
        MoveRight,
        GoStart,
        GoEnd,
        Setup,
        CopyFen,
        ExportImage,
        Home,
        Settings,
        CycleFocus,
        FocusNext,
        FocusPrevious,
        Compare,
        BoardSetup,
        ShowReport,
        Escape,
        Quit,
        CopyPgn,
        ClearShapes,
        GoBranchStart,
        GoBranchEnd,
        NextBranch,
        PreviousBranch,
        NextBranching,
        PreviousBranching,
        ToggleEvalBar,
        ToggleAllEngines,
        ToggleBlur,
        PreviousGame,
        NextGame,
        ToggleSidebar,
        ToggleTabBar,
        PracticeTabAction,
        AnalysisTabAction,
        DatabaseTabAction,
        AnnotateTabAction,
        InfoTabAction,
        AnnotationBrilliant,
        AnnotationGood,
        AnnotationInteresting,
        AnnotationDubious,
        AnnotationMistake,
        AnnotationBlunder,
        RenameTab,
        Reload,
        ToggleFullscreen,
        ClearSavedData,
        OpenLogs,
        CheckForUpdates,
        ShowAbout,
        HideWindow
    ]
);

struct Workspace {
    preferences: Preferences,
    profile_error: Option<String>,
    writes: Option<Task<()>>,
    dirty_preferences: bool,
    comparison: Option<Entity<Document>>,
    setup_board: setup::Setup,
    theme: theme::BoardTheme,
    report_dialog: Option<review::ReportDialog>,
    report_jobs: Vec<review::ReportJob>,
    report_error: Option<(Entity<Document>, String)>,
    report_counter: u64,
    report_runtime: Option<Arc<tokio::runtime::Runtime>>,
    analysis_tab: review::AnalysisTab,
    report_mode: ec_domain::report::EvalChartMode,
    chart_hover: Option<usize>,
    chart_width: f32,
    engine_logs: Vec<logs::EngineLogLine>,
    logs_filter: logs::LogsFilter,
    logs_search: Entity<text_input::TextField>,
    logs_engine: Option<PathBuf>,
    logs_engine_menu_open: bool,
    pub(crate) analysis_panel: pages::analysis_panel::AnalysisPanelState,
    pub(crate) piece_anim: Option<pages::board::PieceAnimation>,
    opening_name: String,
    opening_cache: Option<(Entity<Document>, usize, u64, String)>,
    move_input: String,
    focus: FocusHandle,
    dialog_focus: FocusHandle,
    dialog_opener: Option<FocusHandle>,
    split_focus: FocusHandle,
    split_focus_secondary: FocusHandle,
    wide_layout: layout::LayoutState,
    compact_layout: layout::LayoutState,
    resize_drag: Option<layout::SplitDrag>,
    tab_focus: Vec<FocusHandle>,
    documents: Vec<Entity<Document>>,
    game: usize,
    recent: Vec<PathBuf>,
    engines: Vec<pages::engines::EngineProfile>,
    files: pages::files::FilesState,
    engines_page: pages::engines::EnginesState,
    accounts: pages::accounts::AccountsState,
    catalog: catalog::CatalogState,
    settings_search: Entity<text_input::TextField>,
    page: Page,
    panel_tab: PanelTab,
    settings_section: SettingsSection,
    confirming: bool,
    editor: Entity<Comment>,
    pub(crate) info: info::InfoState,
    pub(crate) fide_http: Arc<dyn ec_accounts::HttpClient>,
    selected: Option<usize>,
    drawing: Option<(usize, char)>,
    promotion: Option<String>,
    board_width: f32,
    resizing: bool,
    load: Option<Task<()>>,
    search: Option<Task<()>>,
    analysis: Option<Analysis>,
    retiring: Vec<std::thread::JoinHandle<()>>,
    generation: u64,
    evaluation: String,
    message: String,
    toasts: ui::ToastQueue,
    pub(crate) updates: updates::UpdatesState,
    pub(crate) vision_model: vision_model_state::VisionModelState,
    play_clock: Arc<dyn ec_game::GameClock>,
    play_service: Option<Arc<pages::play::PlayService>>,
    play_sessions: Vec<Arc<std::sync::Mutex<Option<String>>>>,
    play_counter: u64,
    puzzles: pages::puzzles::Puzzles,
    databases: pages::databases::Databases,
    sound: Arc<ec_sound::SoundPlayer>,
    sound_volume_focus: FocusHandle,
    launch_inbox: LaunchInbox,
    profile_dir: Option<PathBuf>,
    practice_settings: practice_store::PracticeSettingsStore,
    practice_ui: pages::practice::PracticeUi,
    tab_rename: Option<tabs::TabRename>,
    tab_menu: Option<tabs::TabMenu>,
    pub(crate) menu: menus::MenuState,
    confirm: Option<tabs::ConfirmState>,
    file_dialog: Option<tabs::FileDialogState>,
    session_ready: bool,
    /// Set when unreadable saved tabs could not be backed up: `tabs.json` is
    /// then the only copy and must not be replaced.
    session_writes_blocked: bool,
    session_generation: u64,
    session_save: Option<Task<()>>,
    auto_save_generation: u64,
    auto_save_task: Option<Task<()>>,
    auto_save_flush_active: bool,
    session_tab_counter: u64,
    about_open: bool,
    welcome: welcome::WelcomeState,
    home_rep_open: bool,
    home_rep_name: Entity<text_input::TextField>,
    home_rep_black: bool,
    home_rep_error: String,
    window_state: Option<window_state::StoredWindowState>,
    _window_state_sub: Option<gpui::Subscription>,
    window_save: Option<Task<()>>,
}

fn panel_tab_for(preferences: &Preferences) -> PanelTab {
    match preferences.default_panel_tab.as_str() {
        "analysis" => PanelTab::Analysis,
        "database" => PanelTab::Database,
        "annotate" => PanelTab::Annotate,
        "info" => PanelTab::Info,
        _ => PanelTab::Info,
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        self.finish_analysis();
        self.shutdown_play_games();
        self.shutdown_databases();
        self.accounts.shutdown();
    }
}

impl Workspace {
    fn new(cx: &mut Context<Self>) -> Self {
        let profile_dir = preferences::profile_dir_path().ok();
        let (mut preferences, profile_error) = match &profile_dir {
            Some(dir) => match preferences::load_from_dir(dir) {
                Ok(p) => (p, None),
                Err(error) => (Preferences::default(), Some(error)),
            },
            None => match Preferences::load() {
                Ok(p) => (p, None),
                Err(error) => (Preferences::default(), Some(error)),
            },
        };
        let first_run = welcome::welcome_required_for_current_profile(profile_dir.as_deref());
        if first_run {
            preferences.locale = welcome::os_locale();
        }
        Self::build(cx, preferences, profile_error, profile_dir, first_run)
    }

    #[cfg(test)]
    pub(crate) fn new_with_profile_dir(cx: &mut Context<Self>, dir: PathBuf) -> Self {
        let (preferences, profile_error) = match preferences::load_from_dir(&dir) {
            Ok(p) => (p, None),
            Err(error) => (Preferences::default(), Some(error)),
        };
        Self::build(cx, preferences, profile_error, Some(dir), false)
    }

    #[cfg(test)]
    pub(crate) fn new_with_profile_dir_checked(
        cx: &mut Context<Self>,
        dir: PathBuf,
        perf_active: bool,
    ) -> Self {
        let (mut preferences, profile_error) = match preferences::load_from_dir(&dir) {
            Ok(p) => (p, None),
            Err(error) => (Preferences::default(), Some(error)),
        };
        let first_run = welcome::welcome_required(Some(&dir), perf_active);
        if first_run {
            preferences.locale = welcome::os_locale();
        }
        Self::build(cx, preferences, profile_error, Some(dir), first_run)
    }

    #[cfg(test)]
    pub(crate) fn new_first_run_with_profile_dir(cx: &mut Context<Self>, dir: PathBuf) -> Self {
        Self::new_with_profile_dir_checked(cx, dir, false)
    }

    #[cfg(test)]
    pub(crate) fn set_catalog_test_backend(
        &mut self,
        http: Arc<dyn ec_accounts::HttpClient>,
        policy: ec_accounts::NetworkPolicy,
    ) {
        self.catalog = catalog::CatalogState::with_http(http, policy);
    }

    #[cfg(test)]
    pub(crate) fn set_vision_model_test_backend(
        &mut self,
        http: Arc<dyn ec_accounts::HttpClient>,
        policy: ec_accounts::NetworkPolicy,
    ) {
        let ignore_dev_model = self.vision_model.ignore_dev_model;
        self.vision_model = vision_model_state::VisionModelState::with_http(http, policy);
        self.vision_model.ignore_dev_model = ignore_dev_model;
    }

    #[cfg(test)]
    pub(crate) fn disable_dev_vision_model(&mut self) {
        self.vision_model.ignore_dev_model = true;
    }

    fn build(
        cx: &mut Context<Self>,
        preferences: Preferences,
        profile_error: Option<String>,
        profile_dir: Option<PathBuf>,
        first_run: bool,
    ) -> Self {
        i18n::activate(&preferences.locale);
        theme::apply_appearance(
            &preferences.app_theme,
            &preferences.accent_color,
            preferences.font_size,
        );
        let mut initial = Document::new_tab_home();
        initial.lines = preferences.lines.clamp(1, 5);
        cx.on_app_quit(|view, cx| {
            view.cancel_auto_save();
            view.finish_analysis();
            view.shutdown_play_games();
            view.shutdown_databases();
            view.accounts.shutdown();
            // Pending background writes are cancelled; write the final state.
            view.writes = None;
            if view.profile_error.is_none() && view.dirty_preferences {
                if let Some(dir) = &view.profile_dir {
                    let _ = preferences::save_to_dir(dir, &view.preferences);
                } else {
                    let _ = view.preferences.save();
                }
            }
            if let (Some(dir), Some(state)) = (&view.profile_dir, &view.window_state) {
                view.window_save = None;
                let _ = window_state::save_to_dir(dir, state);
            }
            view.session_save = None;
            if !view.welcome.open {
                view.write_session_now(cx);
            }
            async {}
        })
        .detach();
        let editor = cx.new(Comment::new);
        cx.observe(&editor, |view, _, cx| {
            view.mark_session_dirty(cx);
            view.schedule_auto_save(cx);
            cx.notify();
        })
        .detach();
        let info_weak = cx.weak_entity();
        let info = info::InfoState::new(cx, info_weak);
        let native_menus = menus::native_menus(&preferences, cx.platform_info().os);
        cx.set_menus(native_menus);
        let settings_search = cx.new(|cx| text_input::TextField::new(cx, t("Search")));
        cx.observe(&settings_search, |_, _, cx| cx.notify())
            .detach();
        let logs_search = cx.new(|cx| {
            text_input::TextField::new(cx, t("Filter logs..."))
                .with_identity("logs-search", "Filter logs")
                .without_icon()
        });
        cx.observe(&logs_search, |_, _, cx| cx.notify()).detach();
        let puzzles = pages::puzzles::Puzzles::new(cx);
        let databases = pages::databases::Databases::new(cx);
        cx.observe(&databases.search, |_, _, cx| cx.notify())
            .detach();
        cx.observe(&databases.players_search, |view, _, cx| {
            view.database_player_search_changed(cx);
        })
        .detach();
        cx.observe(&databases.tournaments_search, |view, _, cx| {
            view.database_tournament_search_changed(cx);
        })
        .detach();
        let engines_page = pages::engines::EnginesState::new(cx);
        let catalog = catalog::CatalogState::new();
        let accounts = pages::accounts::AccountsState::new(
            profile_dir.clone(),
            databases.service.db.clone(),
            cx,
        );
        cx.observe(&engines_page.search, |_, _, cx| cx.notify())
            .detach();
        let sound = sound::player_from_preferences(&preferences);
        let files = pages::files::FilesState::new(cx);
        let practice_settings = profile_dir
            .as_ref()
            .and_then(|dir| practice_store::read_practice_settings(dir).ok())
            .unwrap_or_default();
        let rep_weak = cx.weak_entity();
        let rep_escape_weak = rep_weak.clone();
        let rep_enter_weak = rep_weak;
        let home_rep_name = cx.new(|cx| {
            text_input::TextField::new(cx, t("Enter repertoire name"))
                .with_identity("home-rep-name", "Repertoire name")
                .without_icon()
                .with_on_enter(move |window, cx| {
                    let weak = rep_enter_weak.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            if view.home_rep_open {
                                view.home_repertoire_submit(window, cx);
                            }
                        });
                    });
                })
                .with_on_escape(move |window, cx| {
                    let weak = rep_escape_weak.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            if view.home_rep_open {
                                view.close_home_repertoire(window, cx);
                            }
                        });
                    });
                })
        });
        let initial_panel_tab = panel_tab_for(&preferences);
        let mut setup_board = setup::Setup::new(&Tree::default().fen());
        setup_board.attach_inputs(cx);
        let welcome = welcome::WelcomeState::new(first_run);
        let mut view = Self {
            comparison: None,
            setup_board,
            theme: theme::BoardTheme::from_key(&preferences.theme),
            report_dialog: None,
            report_jobs: Vec::new(),
            report_error: None,
            report_counter: 0,
            report_runtime: None,
            analysis_tab: review::AnalysisTab::Engines,
            report_mode: ec_domain::report::EvalChartMode::Cp,
            chart_hover: None,
            chart_width: 0.,
            engine_logs: Vec::new(),
            logs_filter: logs::LogsFilter::default(),
            logs_search,
            logs_engine: None,
            logs_engine_menu_open: false,
            analysis_panel: pages::analysis_panel::AnalysisPanelState::default(),
            piece_anim: None,
            opening_name: String::new(),
            opening_cache: None,
            move_input: String::new(),
            focus: cx.focus_handle(),
            dialog_focus: cx.focus_handle().tab_stop(true),
            dialog_opener: None,
            split_focus: cx.focus_handle().tab_stop(true),
            split_focus_secondary: cx.focus_handle().tab_stop(true),
            wide_layout: layout::LayoutState::default(),
            compact_layout: layout::LayoutState::default(),
            resize_drag: None,
            tab_focus: Vec::new(),
            documents: vec![cx.new(|_| initial)],
            game: 0,
            recent: preferences.recent.clone(),
            engines: Vec::new(),
            files,
            engines_page,
            accounts,
            catalog,
            preferences,
            profile_error,
            writes: None,
            dirty_preferences: false,
            settings_search,
            page: Page::Board,
            panel_tab: initial_panel_tab,
            settings_section: SettingsSection::Board,
            confirming: false,
            editor,
            info,
            fide_http: Arc::new(ec_accounts::ReqwestHttpClient::new()),
            selected: None,
            drawing: None,
            promotion: None,
            board_width: 608.,
            resizing: false,
            load: None,
            search: None,
            analysis: None,
            retiring: Vec::new(),
            generation: 0,
            evaluation: String::new(),
            message: String::new(),
            toasts: ui::ToastQueue::new(),
            updates: updates::UpdatesState::new(),
            vision_model: vision_model_state::VisionModelState::new(),
            play_clock: Arc::new(ec_game::SystemClock),
            play_service: None,
            play_sessions: Vec::new(),
            play_counter: 0,
            puzzles,
            databases,
            sound,
            sound_volume_focus: cx.focus_handle().tab_stop(true),
            launch_inbox: LaunchInbox::default(),
            profile_dir: profile_dir.clone(),
            practice_settings,
            practice_ui: pages::practice::PracticeUi::default(),
            tab_rename: None,
            tab_menu: None,
            menu: menus::MenuState::default(),
            confirm: None,
            file_dialog: None,
            session_ready: false,
            session_writes_blocked: false,
            session_generation: 0,
            session_save: None,
            auto_save_generation: 0,
            auto_save_task: None,
            auto_save_flush_active: false,
            session_tab_counter: 0,
            about_open: false,
            welcome,
            home_rep_open: false,
            home_rep_name,
            home_rep_black: false,
            home_rep_error: String::new(),
            window_state: None,
            _window_state_sub: None,
            window_save: None,
        };
        view.set_database_network_enabled(view.preferences.network_enabled, cx);
        for field in view.panel_option_fields() {
            cx.observe(&field, |view, _, cx| {
                view.database_panel_option_fields_changed(cx);
            })
            .detach();
        }
        cx.observe(&view.files.search, |view, _, cx| {
            if view.page == Page::Files {
                cx.notify();
            }
        })
        .detach();
        for field in [
            view.files.create_name.clone(),
            view.files.create_pgn.clone(),
            view.files.create_dir_name.clone(),
            view.files.edit_name.clone(),
        ] {
            cx.observe(&field, |view, _, cx| {
                if view.page == Page::Files {
                    cx.notify();
                }
            })
            .detach();
        }
        cx.observe(&view.home_rep_name, |view, _, cx| {
            if view.page == Page::Home {
                cx.notify();
            }
        })
        .detach();
        let name_field = view.engines_page.name.clone();
        cx.observe(&name_field, |view, field, cx| {
            view.engine_field_edited(pages::engines::EngineField::Name, field.clone(), cx);
        })
        .detach();
        let version_field = view.engines_page.version.clone();
        cx.observe(&version_field, |view, field, cx| {
            view.engine_field_edited(pages::engines::EngineField::Version, field.clone(), cx);
        })
        .detach();
        let elo_field = view.engines_page.elo.clone();
        cx.observe(&elo_field, |view, field, cx| {
            view.engine_field_edited(pages::engines::EngineField::Elo, field.clone(), cx);
        })
        .detach();
        if let Some(dir) = profile_dir
            && !view.welcome.open
        {
            view.load_puzzle_state_from_dir(dir.clone(), cx);
            view.load_database_state_from_dir(dir.clone(), cx);
            view.load_engine_state_from_dir(dir.clone(), cx);
            view.load_account_state_from_dir(dir.clone(), cx);
            view.restore_session_from_dir(&dir, cx);
        }
        view.sync_info(cx);
        view.session_ready = !view.welcome.open;
        view.log_startup();
        view
    }

    fn tree<'a>(&self, cx: &'a App) -> &'a Tree {
        &self.documents[self.game].read(cx).tree
    }

    pub(crate) fn piece_set(&self) -> theme::PieceSet {
        theme::PieceSet::from_key(&self.preferences.piece_set)
    }

    pub(crate) fn notation_symbols(&self) -> bool {
        self.preferences.notation == "symbols"
    }

    pub(crate) fn notation_lan(&self) -> bool {
        self.preferences.notation == "lan"
    }

    pub(crate) fn default_panel_tab(&self) -> PanelTab {
        panel_tab_for(&self.preferences)
    }

    pub(crate) fn play_san_sound(&self, san: &str) {
        if san.is_empty() {
            return;
        }
        self.sound.play(ec_sound::MoveCue::from_san(san));
    }

    pub(crate) fn set_sound_collection(&mut self, collection: &str, cx: &mut Context<Self>) {
        if !ec_sound::collections()
            .iter()
            .any(|entry| entry.id == collection)
        {
            return;
        }
        self.preferences.sound_collection = collection.to_string();
        self.sound.set_collection(collection);
        self.sound.play(ec_sound::MoveCue::default());
        self.persist(cx);
    }

    pub(crate) fn set_sound_volume(&mut self, volume: f32, cx: &mut Context<Self>) {
        if !volume.is_finite() {
            return;
        }
        let volume = volume.clamp(0.0, 1.0);
        self.preferences.sound_volume = volume;
        self.sound.set_volume(volume);
        self.sound.play(ec_sound::MoveCue::default());
        self.persist(cx);
    }

    pub(crate) fn attach_launch_inbox(&mut self, inbox: LaunchInbox, cx: &mut Context<Self>) {
        self.launch_inbox = inbox.clone();
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            loop {
                executor.timer(Duration::from_millis(60)).await;
                let items = inbox.drain();
                if items.is_empty() {
                    if this.update(cx, |_, _| ()).is_err() {
                        break;
                    }
                    continue;
                }
                let alive = this
                    .update(cx, |view, cx| {
                        for item in items {
                            view.handle_raw_launch(item, cx);
                        }
                    })
                    .is_ok();
                if !alive {
                    break;
                }
            }
        })
        .detach();
    }

    fn handle_raw_launch(&mut self, item: RawLaunch, cx: &mut Context<Self>) {
        let actions = match item {
            RawLaunch::Args { cwd, args } => launch::parse_launch_args(&args, &cwd),
            RawLaunch::Urls(urls) => launch::parse_urls(&urls),
        };
        self.handle_launch_actions(actions, cx);
    }

    pub(crate) fn handle_launch_actions(
        &mut self,
        actions: Vec<LaunchAction>,
        cx: &mut Context<Self>,
    ) {
        for action in actions {
            match action {
                LaunchAction::OpenFile(path) => {
                    self.load_game(Some(path), 0, cx);
                }
                LaunchAction::ImportUrl(url) => {
                    self.import_game_url_to_tab(url, cx);
                }
                LaunchAction::Error(message) => {
                    self.message = message;
                    cx.notify();
                }
            }
        }
    }

    fn remember_note(&mut self, cx: &mut Context<Self>) -> bool {
        if self.documents[self.game].read(cx).is_play() {
            return true;
        }
        let note = self.editor.read(cx).text();
        if self.documents[self.game].read(cx).note() == note {
            return true;
        }
        if let Err(error) =
            self.documents[self.game].update(cx, |doc, _| doc.edit(|t| t.set_comment(note)))
        {
            self.message = error.to_string();
            cx.notify();
            return false;
        }
        let committed = self.documents[self.game].read(cx).note();
        if self.editor.read(cx).text() != committed {
            self.editor
                .update(cx, |editor, cx| editor.set_text(committed, cx));
        }
        true
    }

    fn refresh(&mut self, _rebuild: bool, cx: &mut Context<Self>) {
        self.sync_play_board_preferences(cx);
        let active = self.documents[self.game].clone();
        if active.read(cx).new_tab && active.read(cx).tree != Tree::default() {
            active.update(cx, |doc, _| doc.new_tab = false);
        }
        self.drawing = None;
        self.move_input.clear();
        self.selected = None;
        self.promotion = None;
        self.message.clear();
        let play = active.read(cx).is_play();
        let new_tab = active.read(cx).new_tab;
        self.page = if play { Page::Play } else { Page::Board };
        if new_tab {
            self.panel_tab = self.default_panel_tab();
            self.prune_recent(cx);
        }
        if self.panel_tab == PanelTab::Practice && !self.practice_is_repertoire_active(cx) {
            self.panel_tab = self.default_panel_tab();
        }
        if self.page == Page::Board && self.panel_tab == PanelTab::Practice {
            self.practice_ensure_for_active(cx);
        }
        let note = self.documents[self.game].read(cx).note();
        self.editor
            .update(cx, |editor, cx| editor.set_text(note, cx));
        self.analysis_tab = self.documents[self.game].read(cx).analysis_tab;
        self.chart_hover = None;
        let target = self.documents[self.game].clone();
        let revision = target.read(cx).revision;
        let current = self.tree(cx).current();
        if self
            .opening_cache
            .as_ref()
            .is_none_or(|(cached, cached_current, cached_revision, _)| {
                cached != &target || *cached_current != current || *cached_revision != revision
            })
        {
            let name = notation::opening_name(self.tree(cx));
            self.opening_cache = Some((target, current, revision, name));
        }
        self.opening_name = self
            .opening_cache
            .as_ref()
            .map(|(_, _, _, name)| name.clone())
            .unwrap_or_default();
        self.sync_info(cx);
        self.analyse(cx);
        self.sync_database_panel(cx);
        self.mark_session_dirty(cx);
        crate::perf::note_notify();
        cx.notify();
    }

    fn finish_analysis(&mut self) {
        self.cancel_reports();
        self.search = None;
        self.analysis_shutdown();
        if let Some(analysis) = self.analysis.take() {
            analysis.shutdown();
        }
        for worker in self.retiring.drain(..) {
            let _ = worker.join();
        }
    }

    fn analyse(&mut self, cx: &mut Context<Self>) {
        self.search = None;
        self.retiring.retain(|worker| !worker.is_finished());
        if let Some(analysis) = self.analysis.take() {
            self.retiring.extend(analysis.cancel());
        }
        self.analysis_cancel_all(cx);
        self.generation += 1;
        self.evaluation.clear();
        self.sync_tablebase(cx);
        self.analysis_start_enabled(cx);
    }

    fn publish(&mut self, request: (usize, u64), text: String, cx: &mut Context<Self>) {
        if request == (self.game, self.generation) {
            self.evaluation = text;
            crate::perf::note_notify();
            cx.notify();
        }
    }

    fn choose(&mut self, engine: bool, cx: &mut Context<Self>) {
        let target = self.documents[self.game].clone();
        let paths = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                if engine {
                    t("Run trusted UCI executable")
                } else {
                    t("Open a PGN or board image")
                }
                .into(),
            ),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            this.update_in(cx, |view, window, cx| {
                match result {
                    Ok(Ok(Some(mut paths))) => {
                        if let Some(path) = paths.pop() {
                            if engine {
                                if view.documents[view.game]!=target {
                                    view.message="Engine selection cancelled because the active game changed.".into();
                                    cx.notify();
                                    return;
                                }
                                view.engine_quick_add_then(path, cx, |view, path, cx| {
                                    view.set_engine(Some(path), cx);
                                    view.persist(cx);
                                });
                            } else if diagram::supports(&path) {
                                view.open_diagram_with_window(path, Some(window), cx);
                            } else {
                                view.load_game(Some(path), 0, cx);
                            }
                        }
                    }
                    Ok(Err(e)) => view.message = e.to_string(),
                    _ => {}
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn open_in_current_tab(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.load_game_with_mode(Some(path), 0, true, cx);
    }

    fn load_game(&mut self, path: Option<PathBuf>, game: usize, cx: &mut Context<Self>) {
        self.load_game_with_mode(path, game, false, cx);
    }

    fn load_game_with_mode(
        &mut self,
        path: Option<PathBuf>,
        game: usize,
        replace_new_tab: bool,
        cx: &mut Context<Self>,
    ) {
        self.load = None;
        if let Some(path) = path.as_ref().filter(|p| diagram::supports(p)) {
            self.open_diagram(path.clone(), cx);
            return;
        }
        let target = self.documents.get(self.game).cloned().filter(|doc| {
            let doc = doc.read(cx);
            doc.is_untouched_new_tab() || (replace_new_tab && doc.new_tab)
        });
        let replace_new_tab = target.is_some();
        let doc = self.documents[self.game].read(cx);
        let collection = doc.source.clone();
        let origin = path.clone().or_else(|| doc.path.clone());
        if path.is_none()
            && let Some(i) = self.documents.iter().position(|tab| {
                let tab = tab.read(cx);
                tab.index == game
                    && tab
                        .source
                        .as_ref()
                        .zip(collection.as_ref())
                        .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
            })
        {
            self.switch(i, cx);
            return;
        }
        self.message = t("Reading file…").into();
        cx.notify();
        let read = cx.background_spawn(async move {
            let file = match path {
                Some(path)
                    if path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("svg")) =>
                {
                    let (tree, flipped) = image_export::import(&path)?;
                    return Ok((None, tree, flipped));
                }
                Some(path) => Arc::new(Collection::open(path)?),
                None => collection.ok_or("No file open")?,
            };
            let tree = file.parse(game)?;
            Ok::<_, String>((Some(file), tree, false))
        });
        self.load = Some(cx.spawn(async move |this, cx| {
            let result = read.await;
            this.update(cx, |view, cx| match result {
                Ok((file, tree, flipped)) => {
                    if let Some(path) = origin.clone() {
                        Self::recent_entry(&mut view.recent, path);
                        view.persist(cx);
                    }
                    let is_repertoire = origin.as_ref().is_some_and(|path| {
                        std::fs::read(path.with_extension("info"))
                            .ok()
                            .and_then(|bytes| {
                                serde_json::from_slice::<files::FileInfoMetadata>(&bytes).ok()
                            })
                            .is_some_and(|metadata| metadata.kind == files::FileType::Repertoire)
                    });
                    let title = game_title(&tree);
                    let mut doc = Document::new(tree, file, game, origin);
                    doc.flipped = flipped;
                    if let Some(title) = title {
                        doc.custom_title = Some(title);
                    }
                    if is_repertoire {
                        view.panel_tab = PanelTab::Practice;
                    } else {
                        view.panel_tab = view.default_panel_tab();
                    }
                    if replace_new_tab
                        && let Some(target) = target.as_ref()
                        && let Some(position) = view
                            .documents
                            .iter()
                            .position(|document| document == target)
                        && view.documents[position].read(cx).is_untouched_new_tab()
                    {
                        let saved_id = view.documents[position].read(cx).saved_tab_id.clone();
                        doc.saved_tab_id = saved_id;
                        view.documents[position].update(cx, |slot, _| *slot = doc);
                        if view.game == position {
                            view.refresh(true, cx);
                        } else {
                            cx.notify();
                        }
                    } else {
                        view.add_tab(doc, cx);
                    }
                }
                Err(error) => {
                    view.message = error;
                    cx.notify();
                }
            })
            .ok();
        }));
    }

    fn navigate(&mut self, edit: impl FnOnce(&mut Tree), cx: &mut Context<Self>) {
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            return;
        }
        self.documents[self.game].update(cx, |doc, _| edit(&mut doc.tree));
        self.refresh(false, cx);
    }

    pub(crate) fn play(&mut self, uci: &str, cx: &mut Context<Self>) {
        if self.documents[self.game].read(cx).is_play() {
            return;
        }
        if self.panel_tab == PanelTab::Practice && self.practice_board_move(uci, cx) {
            return;
        }
        if !self.remember_note(cx) {
            return;
        }
        let before = self.documents[self.game].read(cx).tree.current();
        let before_fen = self.documents[self.game].read(cx).tree.fen();
        let before_pieces = position(&before_fen);
        let flip_after = self.preferences.flip_board_after_move;
        let mut moved = None;
        let result = self.documents[self.game].update(cx, |doc, _| {
            let result = doc.edit(|t| t.play(uci)).map_err(|e| e.to_string());
            if result.is_ok() && doc.tree.current() != before {
                if flip_after {
                    let black_to_move = doc
                        .tree
                        .fen()
                        .split_whitespace()
                        .nth(1)
                        .is_some_and(|side| side == "b");
                    doc.flipped = black_to_move;
                }
                if let Some((from, to)) = pages::board::last_move_squares(&doc.tree) {
                    let piece = before_pieces.get(from).copied().unwrap_or(' ');
                    if piece != ' ' {
                        moved = Some((
                            from,
                            to,
                            piece,
                            doc.revision,
                            doc.tree.current(),
                            doc.tree.fen(),
                        ));
                    }
                }
            }
            result
        });
        match result {
            Ok(()) => {
                // Like the Tauri tree store's makeMove, every applied move
                // (including moving to an existing child) cues a sound from
                // the destination node's SAN.
                let cue = {
                    let doc = self.documents[self.game].read(cx);
                    let tree = &doc.tree;
                    if tree.current() != before {
                        tree.nodes()
                            .get(tree.current())
                            .map(|node| node.san.clone())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    }
                };
                if !cue.is_empty() {
                    self.sound.play(ec_sound::MoveCue::from_san(&cue));
                }
                if let Some((from, to, piece, revision, node, fen)) = moved {
                    let duration_ms =
                        pages::board::piece_animation_ms(&self.preferences.piece_animation);
                    if duration_ms > 0 {
                        let id = self
                            .piece_anim
                            .as_ref()
                            .map(|anim| anim.id.wrapping_add(1))
                            .unwrap_or(1);
                        self.piece_anim = Some(pages::board::PieceAnimation {
                            id,
                            from,
                            to,
                            piece,
                            revision,
                            node,
                            fen,
                            duration_ms,
                        });
                        let executor = cx.background_executor().clone();
                        cx.spawn(async move |this, cx| {
                            executor.timer(Duration::from_millis(duration_ms)).await;
                            this.update(cx, |view, cx| {
                                if view.piece_anim.as_ref().is_some_and(|anim| anim.id == id) {
                                    view.piece_anim = None;
                                    cx.notify();
                                }
                            })
                            .ok();
                        })
                        .detach();
                    }
                }
                self.refresh(true, cx);
            }
            Err(error) => {
                self.message = error;
                cx.notify();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn set_sound(&mut self, sound: Arc<ec_sound::SoundPlayer>) {
        self.sound = sound;
    }

    fn click(&mut self, to: usize, ctrl: bool, cx: &mut Context<Self>) {
        self.promotion = None;
        let fen = self.tree(cx).fen();
        let mut legal = self.tree(cx).legal_moves();
        if self.preferences.forced_en_passant {
            legal = ec_domain::force_en_passant_moves(&fen, &legal);
        }
        if let Some(from) = self.selected.take() {
            let uci = square(from) + &square(to);
            if legal.contains(&uci) {
                self.play(&uci, cx);
                return;
            }
            if legal.iter().any(|m| m.starts_with(&uci)) {
                if self.preferences.auto_promote && !ctrl {
                    let queen = format!("{uci}q");
                    if legal.contains(&queen) {
                        self.play(&queen, cx);
                        return;
                    }
                }
                self.promotion = Some(uci);
                cx.notify();
                return;
            }
        }
        self.selected = legal
            .iter()
            .any(|m| m.starts_with(&square(to)))
            .then_some(to);
        cx.notify();
    }

    fn cycle_focus(&mut self, _: &CycleFocus, window: &mut Window, cx: &mut Context<Self>) {
        if self.page == Page::Board && self.focus.is_focused(window) {
            self.panel_tab = PanelTab::Annotate;
            cx.notify();
            self.editor
                .update(cx, |editor, cx| editor.focus(window, cx));
        } else if self.page != Page::Board
            || !gpui::Focusable::focus_handle(self.editor.read(cx), cx).is_focused(window)
        {
            window.focus_next(cx);
        } else {
            self.focus.focus(window, cx);
        }
    }

    fn escape(&mut self, _: &Escape, window: &mut Window, cx: &mut Context<Self>) {
        if self.welcome.open {
            if self.welcome.language_open {
                self.welcome.language_open = false;
            }
            window.focus(&self.dialog_focus, cx);
            cx.notify();
            return;
        }
        if self.vision_model.dialog.is_some() {
            self.cancel_vision_model_dialog(Some(window), cx);
            return;
        }
        if self.report_dialog.is_some() {
            self.close_report_dialog(cx);
            self.restore_dialog_opener(window, cx);
            cx.notify();
            return;
        }
        if self.file_dialog.is_some() {
            self.file_dialog_cancel(window, cx);
            self.restore_dialog_opener(window, cx);
            cx.notify();
            return;
        }
        if self.confirm.is_some() {
            self.confirm_cancel(cx);
            self.restore_dialog_opener(window, cx);
            cx.notify();
            return;
        }
        if self.updates.open {
            self.close_update_dialog_with_focus(window, cx);
            cx.notify();
            return;
        }
        if self.about_open {
            self.close_about(window, cx);
            cx.notify();
            return;
        }
        if self.home_rep_open {
            self.close_home_repertoire(window, cx);
            cx.notify();
            return;
        }
        if self.tab_menu.is_some() {
            self.close_tab_menu(cx);
            self.focus.focus(window, cx);
            cx.notify();
            return;
        }
        if self.page == Page::Setup {
            self.setup_cancel(cx);
            self.focus.focus(window, cx);
            cx.notify();
            return;
        }
        if self.page == Page::Files {
            let had_dialog = self.files.dialog_open();
            if !self.files_escape(window, cx) {
                self.page = Page::Board;
                self.sync_database_panel(cx);
            }
            if !had_dialog {
                self.focus.focus(window, cx);
            }
            cx.notify();
            return;
        }
        if matches!(self.page, Page::Databases | Page::DatabaseView) && self.databases_escape(cx) {
            self.focus.focus(window, cx);
            cx.notify();
            return;
        }
        if self.page == Page::Puzzles && self.puzzles.deleting.is_some() {
            self.puzzle_cancel_delete(window, cx);
            cx.notify();
            return;
        }
        if self.page == Page::Puzzles && self.puzzles.add_open {
            self.puzzle_close_add_dialog(window, cx);
            cx.notify();
            return;
        }
        if self.page == Page::Engines {
            if self.engines_page.delete_confirm.is_some() {
                self.engine_cancel_delete(window, cx);
            } else if self.engines_page.json_open {
                self.engine_close_json(window, cx);
            } else if self.engines_page.add_open {
                self.engine_close_add_dialog(window, cx);
            } else {
                self.page = Page::Board;
                self.sync_database_panel(cx);
                self.focus.focus(window, cx);
            }
            cx.notify();
            return;
        }
        if self.page == Page::Accounts {
            if self.accounts.add_open {
                self.account_close_add(cx);
            } else {
                self.page = Page::Board;
                self.sync_database_panel(cx);
            }
            self.focus.focus(window, cx);
            cx.notify();
            return;
        }
        if self.accounts.home_import_open && (self.page == Page::Home || self.page == Page::Board) {
            self.home_import_close(cx);
            self.focus.focus(window, cx);
            cx.notify();
            return;
        }
        if self.page == Page::Play {
            self.move_input.clear();
            self.selected = None;
            self.promotion = None;
            self.message.clear();
            if let Some(play) = self.active_play_tab(cx) {
                play.update(cx, |tab, cx| tab.cancel_selection(cx));
            }
            self.focus.focus(window, cx);
            cx.notify();
            return;
        }
        if self.page == Page::Puzzles {
            self.move_input.clear();
            if self.puzzles.deleting.is_some() {
                self.puzzle_cancel_delete(window, cx);
            } else {
                self.puzzle_cancel_selection(cx);
            }
            self.focus.focus(window, cx);
            cx.notify();
            return;
        }
        self.page = Page::Board;
        self.move_input.clear();
        self.selected = None;
        self.promotion = None;
        self.message.clear();
        self.sync_database_panel(cx);
        self.focus.focus(window, cx);
        cx.notify();
    }

    fn type_move(
        &mut self,
        event: &gpui::KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.menu_keydown(event, window, cx) {
            return;
        }
        let stroke = &event.keystroke;
        let mods = stroke.modifiers;
        let key = stroke.key.as_str();
        if self.confirm.is_some()
            || self.about_open
            || self.updates.open
            || self.report_dialog.is_some()
            || self.vision_model.dialog.is_some()
        {
            return;
        }
        if self.page == Page::Files {
            if (mods.control || mods.platform) && key == "f" {
                self.files
                    .search
                    .update(cx, |field, cx| field.focus(window, cx));
                return;
            }
            if !self.focus.is_focused(window)
                || mods.control
                || mods.platform
                || mods.alt
                || self.confirming
                || self.files.dialog_open()
            {
                return;
            }
            if self.files_key(key, window, cx) {
                cx.notify();
            }
            return;
        }
        if self.focus.is_focused(window)
            && !self.confirming
            && (mods.alt || mods.control)
            && !mods.platform
            && !mods.shift
            && let Ok(digit) = key.parse::<usize>()
            && (1..=9).contains(&digit)
        {
            self.select_tab_ordinal(digit, cx);
            return;
        }
        if self.page == Page::Settings
            && self.settings_section == SettingsSection::Sound
            && self.sound_volume_focus.is_focused(window)
        {
            if !mods.control && !mods.platform && !mods.alt {
                let next = match key {
                    "up" => Some((self.preferences.sound_volume + 0.05).min(1.0)),
                    "down" => Some((self.preferences.sound_volume - 0.05).max(0.0)),
                    _ => None,
                };
                if let Some(next) = next {
                    self.set_sound_volume(next, cx);
                }
            }
            return;
        }
        if !self.focus.is_focused(window)
            || mods.control
            || mods.platform
            || mods.alt
            || self.confirming
            || !matches!(
                self.page,
                Page::Board | Page::Play | Page::Puzzles | Page::Databases | Page::DatabaseView
            )
        {
            return;
        }
        if self.page == Page::Board && self.documents[self.game].read(cx).new_tab {
            return;
        }
        if self.page == Page::Board
            && self.panel_tab == PanelTab::Practice
            && self.practice_ui_key(key, cx)
        {
            return;
        }
        if matches!(self.page, Page::Databases | Page::DatabaseView) && self.databases_key(key, cx)
        {
            return;
        }
        if self.page == Page::Puzzles {
            let promotion = self.puzzles.promotion.is_some();
            if promotion {
                if matches!(key, "q" | "r" | "b" | "n") {
                    let piece = key.chars().next().unwrap();
                    self.puzzle_choose_promotion(piece, cx);
                }
                return;
            }
            if !self.preferences.move_input {
                self.move_input.clear();
                return;
            }
            match key {
                "enter" if !self.move_input.is_empty() => {
                    let mv = std::mem::take(&mut self.move_input).to_ascii_lowercase();
                    self.puzzle_typed_move(mv, cx);
                }
                "backspace" => {
                    self.move_input.pop();
                }
                _ if key.len() == 1
                    && self.move_input.len() < 5
                    && "abcdefgh12345678qrn".contains(key) =>
                {
                    self.move_input.push_str(key)
                }
                _ => return,
            }
            cx.notify();
            return;
        }
        if self.page == Page::Play {
            let Some(play) = self.active_play_tab(cx) else {
                return;
            };
            let promotion = play.read(cx).has_promotion();
            if promotion {
                if matches!(key, "q" | "r" | "b" | "n") {
                    let piece = key.chars().next().unwrap();
                    play.update(cx, |tab, cx| tab.choose_promotion(piece, cx));
                }
                return;
            }
            if !self.preferences.move_input {
                self.move_input.clear();
                return;
            }
            match key {
                "enter" if !self.move_input.is_empty() => {
                    let mv = std::mem::take(&mut self.move_input);
                    let auto_promote = self.preferences.auto_promote;
                    let forced = self.preferences.forced_en_passant;
                    play.update(cx, |tab, cx| {
                        tab.auto_promote = auto_promote;
                        tab.forced_en_passant = forced;
                        tab.typed_move(mv, cx);
                    });
                }
                "backspace" => {
                    self.move_input.pop();
                }
                _ if key.len() == 1
                    && self.move_input.len() < 5
                    && "abcdefgh12345678qrn".contains(key) =>
                {
                    self.move_input.push_str(key)
                }
                _ => return,
            }
            cx.notify();
            return;
        }
        if let Some(prefix) = &self.promotion {
            if matches!(key, "q" | "r" | "b" | "n") {
                self.play(&format!("{prefix}{key}"), cx);
            }
            return;
        }
        if !self.preferences.move_input {
            self.move_input.clear();
            return;
        }
        match key {
            "enter" if !self.move_input.is_empty() => {
                let mv = std::mem::take(&mut self.move_input);
                self.play(&mv, cx);
            }
            "backspace" => {
                self.move_input.pop();
            }
            _ if key.len() == 1
                && self.move_input.len() < 5
                && "abcdefgh12345678qrn".contains(key) =>
            {
                self.move_input.push_str(key)
            }
            _ => return,
        }
        cx.notify();
    }

    /// Captures the focused element as the dialog opener (if not already
    /// inside a dialog) and moves focus to the dialog's initial control.
    pub(crate) fn remember_dialog_opener(&mut self, window: &Window, cx: &App) {
        self.dialog_opener = window.focused(cx);
    }

    pub(crate) fn focus_dialog_control(&self, window: &mut Window, cx: &mut App) {
        window.focus(&self.dialog_focus, cx);
    }

    pub(crate) fn restore_dialog_opener(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(opener) = self.dialog_opener.take() {
            window.focus(&opener, cx);
        } else {
            self.focus.focus(window, cx);
        }
    }

    fn sound_slider_focused(&self, window: &Window) -> bool {
        self.page == Page::Settings
            && self.settings_section == SettingsSection::Sound
            && self.sound_volume_focus.is_focused(window)
    }

    fn back(&mut self, _: &Back, window: &mut Window, cx: &mut Context<Self>) {
        if self.sound_slider_focused(window) {
            cx.stop_propagation();
            let next = (self.preferences.sound_volume - 0.05).max(0.0);
            self.set_sound_volume(next, cx);
            return;
        }
        if let Some((compact, path, direction)) = self.focused_layout_split(window)
            && self.adjust_layout_split_key(compact, &path, direction, "left", cx)
        {
            cx.stop_propagation();
            return;
        }
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.navigate(
            |tree| {
                tree.back();
            },
            cx,
        );
    }
    fn forward(&mut self, _: &Forward, window: &mut Window, cx: &mut Context<Self>) {
        if self.sound_slider_focused(window) {
            cx.stop_propagation();
            let next = (self.preferences.sound_volume + 0.05).min(1.0);
            self.set_sound_volume(next, cx);
            return;
        }
        if let Some((compact, path, direction)) = self.focused_layout_split(window)
            && self.adjust_layout_split_key(compact, &path, direction, "right", cx)
        {
            cx.stop_propagation();
            return;
        }
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        if self.documents[self.game].read(cx).is_play() {
            return;
        }
        let before = self.documents[self.game].read(cx).tree.current();
        self.navigate(
            |tree| {
                tree.forward();
            },
            cx,
        );
        // Matches React's `goToNextNode` (tree.ts): forward navigation plays
        // the destination move's capture/check cue, while back/go-to-start/
        // go-to-end do not.
        let cue = {
            let doc = self.documents[self.game].read(cx);
            if doc.is_play() {
                None
            } else {
                let tree = &doc.tree;
                if tree.current() != before {
                    tree.nodes()
                        .get(tree.current())
                        .map(|node| ec_sound::MoveCue::from_san(&node.san))
                } else {
                    None
                }
            }
        };
        if let Some(cue) = cue {
            self.sound.play(cue);
        }
    }
    fn go_start(&mut self, _: &GoStart, window: &mut Window, cx: &mut Context<Self>) {
        if self.sound_slider_focused(window) {
            cx.stop_propagation();
            self.set_sound_volume(0.0, cx);
            return;
        }
        if let Some((compact, path, direction)) = self.focused_layout_split(window)
            && self.adjust_layout_split_key(compact, &path, direction, "home", cx)
        {
            cx.stop_propagation();
            return;
        }
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.navigate(navigation::go_to_start, cx);
    }
    fn go_end(&mut self, _: &GoEnd, window: &mut Window, cx: &mut Context<Self>) {
        if self.sound_slider_focused(window) {
            cx.stop_propagation();
            self.set_sound_volume(1.0, cx);
            return;
        }
        if let Some((compact, path, direction)) = self.focused_layout_split(window)
            && self.adjust_layout_split_key(compact, &path, direction, "end", cx)
        {
            cx.stop_propagation();
            return;
        }
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.navigate(navigation::go_to_end, cx);
    }
    fn flip(&mut self, _: &Flip, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(self.page, Page::Board | Page::Play | Page::Puzzles) {
            match self.shortcut_gate('f', window, cx) {
                key_actions::ShortcutGate::Defer => {
                    cx.propagate();
                    return;
                }
                key_actions::ShortcutGate::Execute => cx.stop_propagation(),
                key_actions::ShortcutGate::ExecuteAndPropagate => cx.propagate(),
            }
        }
        if self.page == Page::Play {
            if let Some(play) = self.active_play_tab(cx) {
                play.update(cx, |tab, cx| tab.toggle_flip(cx));
            }
            return;
        }
        if self.documents[self.game].read(cx).is_play() {
            return;
        }
        self.documents[self.game].update(cx, |doc, _| doc.flipped = !doc.flipped);
        self.mark_session_dirty(cx);
        cx.notify();
    }
    fn open(&mut self, _: &Open, _: &mut Window, cx: &mut Context<Self>) {
        self.choose(false, cx);
    }
    fn start(&mut self, _: &Start, _: &mut Window, cx: &mut Context<Self>) {
        self.choose(true, cx);
    }
    fn stop(&mut self, _: &Stop, _: &mut Window, cx: &mut Context<Self>) {
        self.set_engine(None, cx);
    }
}

pub(crate) fn game_title(tree: &Tree) -> Option<String> {
    if tree.tags().is_empty() {
        return None;
    }
    let tag = |name: &str| {
        tree.tags()
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.trim().to_string())
    };
    let white = tag("White").unwrap_or_default();
    let black = tag("Black").unwrap_or_default();
    let named = |value: &str| !value.is_empty() && value != "?";
    if named(&white) || named(&black) {
        let white = if white.is_empty() || white == "?" {
            "?"
        } else {
            &white
        };
        let black = if black.is_empty() || black == "?" {
            "?"
        } else {
            &black
        };
        return Some(format!("{white} - {black}"));
    }
    if let Some(event) = tag("Event").filter(|event| !event.is_empty() && event != "?") {
        return Some(event);
    }
    Some("Unknown".into())
}

fn bind_keys(cx: &mut App) {
    // Register the global shortcuts first so the text-input/comment editors'
    // own bindings win (same context depth, later definitions take priority).
    shortcuts::init(cx, &Preferences::load().unwrap_or_default());
    menus::init(cx);
    comment::init(cx);
    text_input::init(cx);
    pages::accounts::init_import_keys(cx);
}

fn main() {
    perf::init_process();
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let cwd = std::env::current_dir().unwrap_or_default();
    #[cfg(gpui_channel_stable)]
    if let Err(error) = profile_migration::prepare_stable_profile_on_startup() {
        eprintln!("Preview profile migration failed: {error}");
    }
    let initial_actions = launch::parse_launch_args(&raw_args, &cwd);
    let inbox = LaunchInbox::default();
    let mut server = None;
    if let Ok(profile_dir) = preferences::profile_dir_path() {
        match instance::forward(&profile_dir, &raw_args, &cwd) {
            Ok(true) => return,
            Ok(false) => match instance::InstanceServer::bind(&profile_dir, inbox.clone()) {
                Ok(bound) => server = Some(bound),
                Err(error) => eprintln!("Single-instance listener unavailable: {error}"),
            },
            Err(error) => {
                eprintln!("Single-instance forwarding failed: {error}");
                match instance::InstanceServer::bind(&profile_dir, inbox.clone()) {
                    Ok(bound) => server = Some(bound),
                    Err(bind_error) => {
                        eprintln!("Single-instance listener unavailable: {bind_error}")
                    }
                }
            }
        }
    }

    let reopen_window: Rc<RefCell<Option<gpui::WindowHandle<Workspace>>>> =
        Rc::new(RefCell::new(None));
    let app = gpui_platform::application()
        .with_assets(Pieces::load_theme())
        .with_quit_mode(QuitMode::LastWindowClosed);
    let url_inbox = inbox.clone();
    app.on_open_urls(move |urls| {
        url_inbox.push(RawLaunch::Urls(urls));
    });
    let reopen_for_callback = Rc::clone(&reopen_window);
    app.on_reopen(move |cx: &mut gpui::App| {
        cx.activate(true);
        if let Some(handle) = *reopen_for_callback.borrow() {
            let _ = handle.update(cx, |view, window, cx| {
                window.activate_window();
                view.focus.focus(window, cx);
            });
        }
    });
    app.run(move |cx: &mut App| {
        let _instance_server = server;
        cx.on_app_quit(|_| {
            perf::finish();
            async {}
        })
        .detach();
        let displays: Vec<window_state::DisplayRect> = cx
            .displays()
            .iter()
            .map(|display| {
                let bounds = display.visible_bounds();
                window_state::DisplayRect {
                    x: f32::from(bounds.origin.x),
                    y: f32::from(bounds.origin.y),
                    width: f32::from(bounds.size.width),
                    height: f32::from(bounds.size.height),
                }
            })
            .collect();
        let saved_window = preferences::profile_dir_path()
            .ok()
            .and_then(|dir| window_state::load_from_dir(&dir));
        let restored = window_state::restored_rect(saved_window, &displays).map(|state| {
            let bounds = Bounds::new(
                gpui::point(px(state.x), px(state.y)),
                size(px(state.width), px(state.height)),
            );
            if state.maximized {
                WindowBounds::Maximized(bounds)
            } else {
                WindowBounds::Windowed(bounds)
            }
        });
        let bounds = restored.unwrap_or_else(|| {
            WindowBounds::centered(
                None,
                size(
                    px(window_state::FIRST_RUN_WIDTH),
                    px(window_state::FIRST_RUN_HEIGHT),
                ),
                cx,
            )
        });
        if perf::baseline_mode() {
            // Minimal window: no workspace, board, engine, profile or input
            // bindings. Same window size/scale handling as the main window so
            // the frame cadence is directly comparable to the drag gate.
            let open = cx.open_window(
                WindowOptions {
                    window_bounds: Some(bounds),
                    window_min_size: Some(size(px(680.), px(540.))),
                    titlebar: Some(gpui::TitlebarOptions {
                        title: Some(brand::WINDOW_TITLE.into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                move |window, cx| {
                    cx.new(|cx| {
                        let view = perf::BaselineAnimation::new(cx);
                        let weak = cx.weak_entity();
                        perf::attach_baseline(window, cx, weak);
                        view
                    })
                },
            );
            cx.spawn(async move |_cx| {
                let _ = open.await;
            })
            .detach();
            cx.activate(true);
            return;
        }
        fonts::register(cx);
        bind_keys(cx);
        let window_inbox = inbox.clone();
        let reopen_for_run = Rc::clone(&reopen_window);
        let open = cx.open_window(
            WindowOptions {
                window_bounds: Some(bounds),
                window_min_size: Some(size(px(680.), px(540.))),
                titlebar: Some(gpui::TitlebarOptions {
                    title: Some(brand::WINDOW_TITLE.into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            move |window, cx| {
                cx.new(|cx| {
                    let mut view = Workspace::new(cx);
                    view.attach_window_state(window, cx);
                    let weak = cx.weak_entity();
                    perf::attach(window, cx, weak.clone());
                    window.on_window_should_close(cx, move |window, cx| {
                        weak.update(cx, |view, cx| view.request_close(true, window, cx))
                            .unwrap_or(true)
                    });
                    view.focus.focus(window, cx);
                    if view.welcome.open {
                        view.focus_welcome(window, cx);
                    }
                    view.attach_launch_inbox(window_inbox, cx);
                    if !initial_actions.is_empty() {
                        view.handle_launch_actions(initial_actions, cx);
                    }
                    view
                })
            },
        );
        cx.spawn(async move |_cx| {
            if let Ok(handle) = open.await {
                *reopen_for_run.borrow_mut() = Some(handle);
            }
        })
        .detach();
        cx.activate(true);
    });
}

#[cfg(test)]
mod acceptance;

/// Temporary directory under its real path. Opened files report canonical
/// paths, which differ from the default on macOS (`/var` links to
/// `/private/var`), so tests comparing paths have to start from this one.
#[cfg(test)]
pub(crate) fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Legacy UI tests expect an empty analysis board on startup; the New Tab
    /// chooser is exercised by the dedicated new-tab tests below.
    fn test_workspace(cx: &mut Context<Workspace>) -> Workspace {
        let mut view = Workspace::new(cx);
        if view.active_is_new_tab(cx) {
            view.convert_new_tab_to_analysis(None, cx);
        }
        // Legacy UI tests assume the Annotate panel, typed move input and no
        // auto-flip; new preference tests use `Workspace::new_with_profile_dir`
        // directly.
        view.panel_tab = PanelTab::Annotate;
        view.preferences.move_input = true;
        view.preferences.flip_board_after_move = false;
        view
    }

    #[gpui::test]
    fn right_drag_annotations_are_undoable(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|_, cx| test_workspace(cx));
        cx.run_until_parked();
        let from = cx.debug_bounds("e2").unwrap().center();
        let to = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_mouse_down(from, MouseButton::Right, Default::default());
        cx.simulate_mouse_up(to, MouseButton::Right, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            // The arrow is stored as markup but hidden from the comment editor.
            let tree = view.tree(cx);
            assert_eq!(tree.nodes()[tree.current()].comments, ["[%cal Ge2e4]"]);
            assert_eq!(view.editor.read(cx).text(), "");
        });
        cx.simulate_keystrokes(shortcut!("z"));
        workspace.update(cx, |view, cx| assert!(!view.dirty(0, cx)));
    }

    #[gpui::test]
    fn setup_and_report_preserve_active_game(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.play("e4", cx));
        cx.simulate_keystrokes(shortcut!("shift-e"));
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(view.page == Page::Setup));
        cx.simulate_keystrokes(shortcut!("shift-r"));
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert!(view.page == Page::Board);
            assert!(view.panel_tab == PanelTab::Analysis);
            assert!(view.analysis_tab == review::AnalysisTab::Report);
            assert!(view.report_dialog.is_some());
        });
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(view.report_dialog.is_none()));
        let start = cx.debug_bounds("report-move-0").unwrap().center();
        cx.simulate_click(start, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.page == Page::Board);
            assert_eq!(view.tree(cx).current(), 0);
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
            assert!(view.dirty(0, cx));
        });
    }

    #[gpui::test]
    fn keyboard_play_and_comment_focus(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.simulate_keystrokes("e 2 e 4 enter tab");
        cx.simulate_input("test");
        cx.simulate_keystrokes("tab c 7 c 5 enter");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[1].comments, ["test"]);
            assert_eq!(view.tree(cx).nodes()[2].san, "c5");
        });
    }

    #[gpui::test]
    fn comment_undo_shortcut_stays_inside_comment_field(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.simulate_keystrokes("e 2 e 4 enter tab");
        cx.simulate_input("draft");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.editor.read(cx).text(), "draft");
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
        });
        // Workspace-level Cmd/Ctrl+Z must be consumed by the focused comment
        // editor rather than undoing the move on the board.
        cx.simulate_keystrokes(shortcut!("z"));
        workspace.update(cx, |view, cx| {
            assert_eq!(view.editor.read(cx).text(), "");
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
        });
        cx.simulate_keystrokes(shortcut!("shift-z"));
        workspace.update(cx, |view, cx| {
            assert_eq!(view.editor.read(cx).text(), "draft");
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
        });
    }

    fn open_test_workspace(
        cx: &mut gpui::TestAppContext,
    ) -> (Entity<Workspace>, &mut gpui::VisualTestContext) {
        cx.update(bind_keys);
        cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        })
    }

    #[gpui::test]
    fn dirty_close_and_save_dialogs(cx: &mut gpui::TestAppContext) {
        let (workspace, cx) = open_test_workspace(cx);
        workspace.update(cx, |view, _| view.preferences.auto_save = false);
        workspace.update(cx, |view, cx| view.play("e4", cx));
        cx.simulate_keystrokes(shortcut!("w"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_some());
        let cancel = cx.debug_bounds("confirm-cancel").unwrap().center();
        cx.simulate_click(cancel, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_none());
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
        });

        // Untitled tab: Ctrl/Cmd+S prompts Save As, then subsequent saves
        // write into that file in place and clear the dirty flag.
        let dir = crate::canonical_tempdir().unwrap();
        let path = dir.path().join("new.pgn");
        cx.simulate_keystrokes(shortcut!("s"));
        cx.simulate_new_path_selection(|_| Some(path.clone()));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.dirty(0, cx));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "1. e4 *");
            assert_eq!(view.documents[0].read(cx).title(cx), "new.pgn");
            assert!(view.documents[0].read(cx).source.is_some());
            view.play("e5", cx);
        });
        cx.simulate_keystrokes(shortcut!("s"));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.dirty(0, cx));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "1. e4 e5 *");
            assert_eq!(view.documents[0].read(cx).title(cx), "new.pgn");
        });

        // Close-dirty "Save and Close" on a file-backed tab saves in place
        // without prompting.
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| doc.tree.select(2));
            view.play("Nf3", cx);
        });
        cx.simulate_keystrokes(shortcut!("w"));
        cx.run_until_parked();
        let save = cx.debug_bounds("confirm-save").unwrap().center();
        cx.simulate_click(save, Default::default());
        cx.run_until_parked();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1. e4 e5 2. Nf3 *");
        assert!(cx.debug_bounds("confirm-dialog").is_none());
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.tree(cx), &Tree::default());
        });

        // Untitled dirty tab: Save and Close still prompts Save As.
        workspace.update(cx, |view, cx| {
            view.play("d4", cx);
        });
        let saved_close = dir.path().join("saved-close.pgn");
        cx.simulate_keystrokes(shortcut!("w"));
        cx.run_until_parked();
        let save = cx.debug_bounds("confirm-save").unwrap().center();
        cx.simulate_click(save, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_some());
        cx.simulate_new_path_selection(|_| Some(saved_close.clone()));
        cx.run_until_parked();
        assert_eq!(std::fs::read_to_string(&saved_close).unwrap(), "1. d4 *");
        assert!(cx.debug_bounds("confirm-dialog").is_none());

        // Discard closes without writing.
        workspace.update(cx, |view, cx| view.play("d4", cx));
        cx.simulate_keystrokes(shortcut!("w"));
        cx.run_until_parked();
        let discard = cx.debug_bounds("confirm-discard").unwrap().center();
        cx.simulate_click(discard, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| assert_eq!(view.tree(cx), &Tree::default()));
    }

    #[gpui::test]
    fn save_in_place_keeps_other_games_and_save_as_never_clobbers(cx: &mut gpui::TestAppContext) {
        let (workspace, cx) = open_test_workspace(cx);
        let dir = crate::canonical_tempdir().unwrap();
        let path = dir.path().join("multi.pgn");
        let first = "[Event \"One\"]\r\n[White \"A\"]\r\n[Result \"*\"]\r\n\r\n1. e4 {keep\r\ncomment} e5 *\r\n\r\n";
        let second =
            "[Event \"Two\"]\n[White \"B\"]  \n[Result \"*\"]\n\n  1.   d4\t{odd   space} d5 *\n\n";
        let third = "[Event \"Three\"]\n[White \"C\"]\n[Result \"*\"]\n\n1. c4 c5 *\n";
        let original = format!("{first}{second}{third}");
        std::fs::write(&path, &original).unwrap();
        workspace.update(cx, |view, cx| view.load_game(Some(path.clone()), 1, cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            let doc = view.documents[view.game].read(cx);
            assert_eq!(doc.index, 1);
            view.documents[view.game].update(cx, |doc, _| doc.tree.select(2));
        });
        workspace.update(cx, |view, cx| view.play("Nc3", cx));
        cx.simulate_keystrokes(shortcut!("s"));
        cx.run_until_parked();
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(
            updated.starts_with(first),
            "game 1 bytes changed: {updated:?}"
        );
        assert!(
            updated.ends_with(third),
            "game 3 bytes changed: {updated:?}"
        );
        assert!(updated.contains("Nc3"));
        workspace.update(cx, |view, cx| assert!(!view.dirty(view.game, cx)));

        // Explicit Save As always prompts and refuses to replace an existing
        // file or symlink.
        let existing = dir.path().join("existing.pgn");
        std::fs::write(&existing, "keep me").unwrap();
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| doc.tree.select(3));
            view.play("e6", cx);
        });
        cx.simulate_keystrokes(shortcut!("shift-s"));
        cx.simulate_new_path_selection(|_| Some(existing.clone()));
        cx.run_until_parked();
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "keep me");
        workspace.update(cx, |view, cx| {
            assert!(view.dirty(view.game, cx));
            assert!(view.message.contains("Save failed"), "{}", view.message);
        });

        // A fresh Save As path updates the origin, title and dirty flag.
        let copy = dir.path().join("copy.pgn");
        cx.simulate_keystrokes(shortcut!("shift-s"));
        cx.simulate_new_path_selection(|_| Some(copy.clone()));
        cx.run_until_parked();
        assert!(std::fs::read_to_string(&copy).unwrap().contains("e6"));
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            assert_eq!(
                doc.path.as_deref(),
                Some(std::fs::canonicalize(&copy).unwrap().as_path())
            );
            assert!(!view.dirty(view.game, cx));
        });
    }

    #[gpui::test]
    fn external_change_shows_conflict_dialog_and_overwrite_proceeds(cx: &mut gpui::TestAppContext) {
        let (workspace, cx) = open_test_workspace(cx);
        let dir = crate::canonical_tempdir().unwrap();
        let path = dir.path().join("game.pgn");
        std::fs::write(&path, "[White \"Alice\"]\n[Black \"Bob\"]\n\n1. e4 e5 *\n").unwrap();
        workspace.update(cx, |view, cx| view.load_game(Some(path.clone()), 0, cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| doc.tree.select(2));
            view.play("Nf3", cx);
        });
        let external = "[White \"Changed\"]\n\n1. d4 *\n";
        std::fs::write(&path, external).unwrap();
        cx.simulate_keystrokes(shortcut!("s"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("file-dialog").is_some());
        assert!(cx.debug_bounds("file-dialog-overwrite").is_some());
        assert!(cx.debug_bounds("file-dialog-save-as").is_some());
        assert!(cx.debug_bounds("file-dialog-cancel").is_some());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), external);
        workspace.update(cx, |view, cx| {
            assert!(view.dirty(view.game, cx));
            assert!(view.message.contains("changed on disk"), "{}", view.message);
        });
        // Cancel leaves the file untouched.
        let cancel = cx.debug_bounds("file-dialog-cancel").unwrap().center();
        cx.simulate_click(cancel, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("file-dialog").is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), external);

        // Save As from the conflict dialog writes a new file and keeps the
        // externally changed file untouched.
        cx.simulate_keystrokes(shortcut!("s"));
        cx.run_until_parked();
        let save_as = cx.debug_bounds("file-dialog-save-as").unwrap().center();
        cx.simulate_click(save_as, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("file-dialog").is_none());
        let copy = dir.path().join("conflict-copy.pgn");
        cx.simulate_new_path_selection(|_| Some(copy.clone()));
        cx.run_until_parked();
        assert!(std::fs::read_to_string(&copy).unwrap().contains("Nf3"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), external);
        workspace.update(cx, |view, cx| assert!(!view.dirty(view.game, cx)));

        // Overwrite proceeds after a fresh external change on the new origin.
        workspace.update(cx, |view, cx| {
            view.change(
                |tree| {
                    let _ = tree.set_comment("second edit".into());
                },
                cx,
            );
        });
        let external_two = "[White \"Changed Again\"]\n\n1. c4 *\n";
        std::fs::write(&copy, external_two).unwrap();
        cx.simulate_keystrokes(shortcut!("s"));
        cx.run_until_parked();
        let overwrite = cx.debug_bounds("file-dialog-overwrite").unwrap().center();
        cx.simulate_click(overwrite, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("file-dialog").is_none());
        let overwritten = std::fs::read_to_string(&copy).unwrap();
        assert!(overwritten.contains("{second edit}"), "{overwritten}");
        assert!(!overwritten.contains("Changed Again"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), external);
        workspace.update(cx, |view, cx| assert!(!view.dirty(view.game, cx)));
    }

    #[gpui::test]
    fn read_only_file_is_refused_and_offers_save_as(cx: &mut gpui::TestAppContext) {
        let (workspace, cx) = open_test_workspace(cx);
        let dir = crate::canonical_tempdir().unwrap();
        let path = dir.path().join("readonly.pgn");
        std::fs::write(&path, "[White \"Alice\"]\n\n1. e4 *\n").unwrap();
        workspace.update(cx, |view, cx| view.load_game(Some(path.clone()), 0, cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| doc.tree.select(1));
            view.play("e5", cx);
        });
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        cx.simulate_keystrokes(shortcut!("s"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("file-dialog").is_some());
        assert!(cx.debug_bounds("file-dialog-save-as").is_some());
        assert!(cx.debug_bounds("file-dialog-overwrite").is_none());
        assert!(std::fs::read_to_string(&path).unwrap().contains("1. e4 *"));
        workspace.update(cx, |view, cx| {
            assert!(view.dirty(view.game, cx));
            assert!(view.message.contains("read-only"), "{}", view.message);
        });
        let save_as = cx.debug_bounds("file-dialog-save-as").unwrap().center();
        cx.simulate_click(save_as, Default::default());
        cx.run_until_parked();
        let copy = dir.path().join("readonly-copy.pgn");
        cx.simulate_new_path_selection(|_| Some(copy.clone()));
        cx.run_until_parked();
        assert!(std::fs::read_to_string(&copy).unwrap().contains("e5"));
        assert!(std::fs::read_to_string(&path).unwrap().contains("1. e4 *"));
        workspace.update(cx, |view, cx| assert!(!view.dirty(view.game, cx)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        }
    }

    #[gpui::test]
    fn unrepresentable_character_in_legacy_file_is_refused_and_offers_save_as(
        cx: &mut gpui::TestAppContext,
    ) {
        let (workspace, cx) = open_test_workspace(cx);
        let dir = crate::canonical_tempdir().unwrap();
        let path = dir.path().join("latin1.pgn");
        let mut original =
            b"[Event \"M\xfcller\"]\r\n[White \"A\"]\r\n\r\n1. e4 *\r\n\r\n".to_vec();
        original.extend_from_slice(b"[Event \"Two\"]\r\n[White \"B\"]\r\n\r\n1. d4 *\r\n");
        std::fs::write(&path, &original).unwrap();
        workspace.update(cx, |view, cx| view.load_game(Some(path.clone()), 1, cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.change(
                |tree| {
                    let _ = tree.set_comment("Ж".into());
                },
                cx,
            );
        });
        cx.simulate_keystrokes(shortcut!("s"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("file-dialog").is_some());
        assert!(cx.debug_bounds("file-dialog-save-as").is_some());
        assert!(cx.debug_bounds("file-dialog-overwrite").is_none());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        workspace.update(cx, |view, cx| {
            assert!(view.dirty(view.game, cx));
            assert!(view.message.contains("text encoding"), "{}", view.message);
        });
        let save_as = cx.debug_bounds("file-dialog-save-as").unwrap().center();
        cx.simulate_click(save_as, Default::default());
        cx.run_until_parked();
        let copy = dir.path().join("legacy-copy.pgn");
        cx.simulate_new_path_selection(|_| Some(copy.clone()));
        cx.run_until_parked();
        assert!(std::fs::read_to_string(&copy).unwrap().contains("Ж"));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        workspace.update(cx, |view, cx| assert!(!view.dirty(view.game, cx)));
    }

    #[gpui::test]
    fn tab_edits_survive_reordering_and_export(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.play("e4", cx);
            view.play("e5", cx);
            view.navigate(|t| t.back(), cx);
            view.play("c5", cx);
            view.change(|t| t.toggle_nag(1), cx);
            view.editor
                .update(cx, |editor, cx| editor.set_text("Sicilian ♟".into(), cx));
        });
        cx.simulate_keystrokes(shortcut!("n"));
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert!(!view.dirty(1, cx));
            view.play("d4", cx);
            view.reorder(0, cx);
            view.switch(1, cx);
            assert_eq!(view.editor.read(cx).text(), "Sicilian ♟");
        });
        cx.simulate_keystrokes(shortcut!("shift-p"));
        cx.simulate_keystrokes(shortcut!("shift-d"));
        workspace.update(cx, |view, cx| assert_eq!(view.tree(cx).current(), 1));
        cx.simulate_keystrokes(shortcut!("z"));
        workspace.update(cx, |view, cx| {
            let tree = view.tree(cx);
            assert_eq!(tree.nodes()[1].children[0], tree.current());
            let dir = crate::canonical_tempdir().unwrap();
            let path = dir.path().join("tab.pgn");
            save::save_as(&path, tree).unwrap();
            let reopened = Collection::open(path).unwrap().parse(0).unwrap();
            assert_eq!(reopened.to_pgn(), tree.to_pgn());
            assert!(reopened.to_pgn().contains("c5 $1 {Sicilian ♟}"));
            view.switch(0, cx);
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
        });
    }

    #[gpui::test]
    fn drag_and_edit_unicode_comment(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|_, cx| test_workspace(cx));
        cx.simulate_scale_factor_change(1.5);
        cx.run_until_parked();
        let from = cx.debug_bounds("e2").unwrap().center();
        let to = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_mouse_down(from, MouseButton::Left, Default::default());
        cx.simulate_mouse_move(
            from + gpui::point(px(0.), px(-10.)),
            MouseButton::Left,
            Default::default(),
        );
        cx.simulate_mouse_move(to, MouseButton::Left, Default::default());
        cx.simulate_mouse_up(to, MouseButton::Left, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| assert_eq!(view.tree(cx).current(), 1));
        let input = cx.debug_bounds("comment").unwrap().center();
        cx.simulate_click(input, Default::default());
        cx.simulate_input("棋♟");
        cx.simulate_keystrokes("left backspace");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).current(), 1);
            assert_eq!(view.editor.read(cx).text(), "♟");
        });
    }

    #[test]
    fn inline_moves_render_variations_and_markers() {
        let tree = Tree::parse("1. e4 e5 (1... c5 2. Nf3) 2. Nf3 Nc6 *").unwrap();
        let tokens = inline_moves(&tree);
        let text: Vec<&str> = tokens.iter().map(|token| token.text.as_str()).collect();
        assert_eq!(
            text,
            ["1. e4", "e5", "(", "1… c5", "2. Nf3", ")", "2. Nf3", "Nc6"]
        );
        assert!(
            tokens
                .iter()
                .filter(|token| token.id.is_some())
                .all(|token| !token.aria.is_empty())
        );
        let annotated = Tree::parse("1. e4 $1 {strong} *").unwrap();
        let tokens = inline_moves(&annotated);
        assert_eq!(tokens[0].text, "1. e4!  •");
        assert_eq!(tokens[0].quality, Some(1));
        // Quality glyphs attach to the move, position glyphs follow it and
        // NAGs without a glyph keep their PGN form.
        let annotated = Tree::parse("1. e4 $16 $4 $99 *").unwrap();
        let tokens = inline_moves(&annotated);
        assert_eq!(tokens[0].text, "1. e4?? ± $99");
        assert_eq!(tokens[0].quality, Some(4));
        assert!(tokens[0].aria.contains("Blunder"), "{}", tokens[0].aria);
        // Engine evaluations are markup, not a comment worth flagging.
        let evaluated = Tree::parse("1. e4 { [%eval 0.25] } e5 { [%eval 0.3] good } *").unwrap();
        let tokens = inline_moves(&evaluated);
        assert_eq!(tokens[0].text, "1. e4");
        assert_eq!(tokens[1].text, "e5  •");
        assert!(!tokens[0].aria.contains("??"));
        assert!(theme::annotation_color(4).is_some());
    }

    #[test]
    fn player_labels_include_elo_from_headers() {
        let tree = Tree::parse(
            "[White \"Alice\"]\n[Black \"Bob\"]\n[WhiteElo \"1800\"]\n[BlackElo \"+1501\"]\n\n1. e4 *",
        )
        .unwrap();
        assert_eq!(
            player_label(&tree, "White").as_deref(),
            Some("Alice (1800)")
        );
        assert_eq!(player_label(&tree, "Black").as_deref(), Some("Bob (1501)"));
        let plain = Tree::parse("[White \"Alice\"]\n\n1. e4 *").unwrap();
        assert_eq!(player_label(&plain, "White").as_deref(), Some("Alice"));
        assert_eq!(player_label(&plain, "Black"), None);
    }

    #[gpui::test]
    fn navigation_jumps_to_start_and_end(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            for mv in ["e4", "e5", "Nf3", "Nc6"] {
                view.play(mv, cx);
            }
        });
        cx.simulate_keystrokes("home");
        workspace.update(cx, |view, cx| assert_eq!(view.tree(cx).current(), 0));
        cx.simulate_keystrokes("end");
        workspace.update(cx, |view, cx| assert_eq!(view.tree(cx).current(), 4));
    }

    #[gpui::test]
    fn tab_close_button_closes_by_index(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.play("d4", cx));
        cx.simulate_keystrokes(shortcut!("n"));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert_eq!(view.game, 1);
            assert!(view.dirty(0, cx));
        });
        let close_first = cx.debug_bounds("tab-close-0").unwrap().center();
        cx.simulate_click(close_first, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_some());
        let cancel = cx.debug_bounds("confirm-cancel").unwrap().center();
        cx.simulate_click(cancel, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.documents.len(), 2));
        cx.simulate_click(close_first, Default::default());
        cx.run_until_parked();
        let discard = cx.debug_bounds("confirm-discard").unwrap().center();
        cx.simulate_click(discard, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.game, 0);
            assert_eq!(view.tree(cx), &Tree::default());
        });
        cx.simulate_keystrokes(shortcut!("n"));
        cx.run_until_parked();
        let close_first = cx.debug_bounds("tab-close-0").unwrap().center();
        cx.simulate_click(close_first, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_none());
        workspace.update(cx, |view, _| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.game, 0);
        });
    }

    #[gpui::test]
    fn closing_last_tab_opens_new_tab(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            assert!(view.documents[0].read(cx).new_tab);
            view.convert_new_tab_to_analysis(None, cx);
            assert!(!view.documents[0].read(cx).new_tab);
        });
        cx.run_until_parked();
        cx.simulate_keystrokes(shortcut!("w"));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.game, 0);
            assert!(view.documents[0].read(cx).new_tab);
            assert_eq!(view.documents[0].read(cx).title(cx), t("New Tab"));
            assert!(!view.dirty(0, cx));
        });
        assert!(cx.debug_bounds("newtab-page").is_some());

        // The tab-bar `+` button creates another New Tab.
        let plus = cx.debug_bounds("tab-new").unwrap().center();
        cx.simulate_click(plus, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert!(view.documents[view.game].read(cx).new_tab);
        });
    }

    #[gpui::test]
    fn panels_and_settings_sections_switch(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        let info = cx.debug_bounds("panel-tab-info").unwrap().center();
        cx.simulate_click(info, Default::default());
        workspace.update(cx, |view, _| assert!(view.panel_tab == PanelTab::Info));
        cx.simulate_keystrokes(shortcut!(","));
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(view.page == Page::Settings));
        let board = cx.debug_bounds("settings-section-board").unwrap().center();
        cx.simulate_click(board, Default::default());
        workspace.update(cx, |view, _| {
            assert!(view.settings_section == SettingsSection::Board)
        });
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.page = Page::Home;
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("home-page").is_some());
    }

    #[gpui::test]
    fn fractional_board_hits_and_stale_results(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|_, cx| test_workspace(cx));
        cx.simulate_scale_factor_change(1.25);
        cx.run_until_parked();
        for (flipped, from, to) in [(false, "e2", "e4"), (true, "e7", "e5")] {
            workspace.update(cx, |view, cx| {
                view.documents[view.game].update(cx, |doc, _| doc.flipped = flipped);
                cx.notify();
            });
            cx.run_until_parked();
            let origin = cx.debug_bounds(from).unwrap().center();
            let destination = cx.debug_bounds(to).unwrap().center();
            assert!(origin.y > destination.y);
            cx.simulate_click(origin, Default::default());
            cx.simulate_click(destination, Default::default());
            cx.run_until_parked();
        }
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes().len(), 3);
            let previous = (view.game, view.generation);
            view.navigate(
                |tree| {
                    tree.back();
                },
                cx,
            );
            view.publish(previous, "old".into(), cx);
            assert!(view.evaluation.is_empty());
            view.play("c7c5", cx);
            assert_eq!(view.tree(cx).nodes()[1].children.len(), 2);
        });
    }
    #[gpui::test]
    fn side_panel_tab_order_and_per_tab_analysis_subtab(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        let xs: Vec<f32> = [
            "panel-tab-analysis",
            "panel-tab-database",
            "panel-tab-annotate",
            "panel-tab-info",
        ]
        .iter()
        .map(|id| {
            let bounds = cx
                .debug_bounds(id)
                .unwrap_or_else(|| panic!("missing panel tab {id}"));
            f32::from(bounds.origin.x)
        })
        .collect();
        assert!(
            xs.windows(2).all(|pair| pair[0] < pair[1]),
            "panel tab order: {xs:?}"
        );

        workspace.update(cx, |view, cx| {
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(review::AnalysisTab::Report, cx);
            assert_eq!(
                view.documents[0].read(cx).analysis_tab,
                review::AnalysisTab::Report
            );
            view.add_tab(Document::new(Tree::default(), None, 0, None), cx);
            assert_eq!(view.game, 1);
            assert_eq!(view.analysis_tab, review::AnalysisTab::Engines);
            view.set_analysis_tab(review::AnalysisTab::Logs, cx);
            view.switch(0, cx);
            assert_eq!(view.analysis_tab, review::AnalysisTab::Report);
            assert_eq!(
                view.documents[0].read(cx).analysis_tab,
                review::AnalysisTab::Report
            );
            view.switch(1, cx);
            assert_eq!(view.analysis_tab, review::AnalysisTab::Logs);
            assert_eq!(
                view.documents[1].read(cx).analysis_tab,
                review::AnalysisTab::Logs
            );
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("analysis-tab-engines").is_some());
        assert!(cx.debug_bounds("analysis-tab-report").is_some());
        assert!(cx.debug_bounds("analysis-tab-logs").is_some());
    }

    #[gpui::test]
    fn analysis_logs_panel_filters_gui_and_engine_lines(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.panel_tab = PanelTab::Analysis;
            let target = view.documents[0].clone();
            view.record_engine_log(
                target.clone(),
                None,
                logs::LogKind::Gui,
                "position fen 8/8/8/8/8/8/8/8 w - - 0 1",
            );
            view.record_engine_log(
                target,
                None,
                logs::LogKind::Engine,
                "info depth 10 score cp 25 pv e2e4",
            );
            view.set_analysis_tab(review::AnalysisTab::Logs, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("logs-panel").is_some());
        assert!(cx.debug_bounds("logs-filter-all").is_some());
        assert!(cx.debug_bounds("logs-export").is_some());
        assert!(cx.debug_bounds("log-line-0").is_some());
        assert!(cx.debug_bounds("log-line-1").is_some());

        let gui = cx.debug_bounds("logs-filter-gui").unwrap().center();
        cx.simulate_click(gui, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("log-line-0").is_some());
        assert!(cx.debug_bounds("log-line-1").is_none());
        workspace.update(cx, |view, _| {
            assert_eq!(view.logs_filter, logs::LogsFilter::Gui)
        });

        let engine = cx.debug_bounds("logs-filter-engine").unwrap().center();
        cx.simulate_click(engine, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("log-line-0").is_some());
        assert!(cx.debug_bounds("log-line-1").is_none());
        workspace.update(cx, |view, _| {
            assert_eq!(view.logs_filter, logs::LogsFilter::Engine)
        });
    }

    #[gpui::test]
    fn notation_header_toggles_comments_variations_table_and_blur(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.documents[0].update(cx, |doc, _| {
                doc.tree = Tree::parse("1. e4 $1 {strong} (1. d4 d5) e5 *").unwrap();
            });
            view.refresh(true, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("notation-toggle-comments").is_some());
        assert!(cx.debug_bounds("notation-toggle-variations").is_some());
        assert!(cx.debug_bounds("notation-toggle-table").is_some());
        assert!(cx.debug_bounds("notation-toggle-moves").is_some());
        assert!(cx.debug_bounds("notation-var-toggle-").is_some());

        let comments = cx
            .debug_bounds("notation-toggle-comments")
            .unwrap()
            .center();
        cx.simulate_click(comments, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.documents[view.game].read(cx).show_comments)
        });

        let variations = cx
            .debug_bounds("notation-toggle-variations")
            .unwrap()
            .center();
        cx.simulate_click(variations, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.documents[view.game].read(cx).show_variations)
        });
        assert!(cx.debug_bounds("notation-var-toggle-").is_none());

        let table = cx.debug_bounds("notation-toggle-table").unwrap().center();
        cx.simulate_click(table, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.documents[view.game].read(cx).notation_table);
            assert!(view.preferences.table_view);
        });

        let moves = cx.debug_bounds("notation-toggle-moves").unwrap().center();
        cx.simulate_click(moves, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.documents[view.game].read(cx).notation_blurred)
        });
        assert!(cx.debug_bounds("moves-blur-overlay").is_some());
    }

    #[gpui::test]
    fn report_chart_click_wdl_alert_and_eval_bar_number(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.documents[0].update(cx, |doc, _| {
                doc.tree = Tree::parse("1. e4 {[%eval +0.50]} e5 {[%eval -0.50]} *").unwrap();
                doc.tree.select(1);
            });
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(review::AnalysisTab::Report, cx);
            view.refresh(true, cx);
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(review::AnalysisTab::Report, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("eval-bar-number").is_some());

        let wdl = cx.debug_bounds("report-mode-wdl").unwrap().center();
        cx.simulate_click(wdl, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("report-wdl-alert").is_some());
        assert!(cx.debug_bounds("report-chart-hit").is_none());

        let cp = cx.debug_bounds("report-mode-cp").unwrap().center();
        cx.simulate_click(cp, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("report-wdl-alert").is_none());
        let bounds = cx.debug_bounds("report-chart-hit").unwrap();
        let click = gpui::point(
            bounds.origin.x + bounds.size.width - px(2.0),
            bounds.origin.y + bounds.size.height / 2.0,
        );
        cx.simulate_click(click, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).current(), 2);
            assert_eq!(view.tree(cx).nodes()[2].san, "e5");
        });
    }

    #[test]
    fn notation_symbols_and_last_move_squares() {
        use pages::board::{add_piece_symbol, inline_moves_with, last_move_squares};
        assert_eq!(add_piece_symbol("Nf3"), "♘f3");
        assert_eq!(add_piece_symbol("Qh5+"), "♕h5+");
        assert_eq!(add_piece_symbol("e4"), "e4");
        let tree = Tree::parse("1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 *").unwrap();
        let symbols = inline_moves_with(&tree, true);
        let text: Vec<&str> = symbols.iter().map(|token| token.text.as_str()).collect();
        assert_eq!(text, ["1. e4", "e5", "2. ♘f3", "♘c6", "3. ♗b5", "a6"]);
        let tree = Tree::parse("1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 *").unwrap();
        let mut expected = vec![
            (52usize, 36usize), // e2-e4
            (12, 28),           // e7-e5
            (62, 45),           // Ng1-f3
            (1, 18),            // Nb8-c6
            (61, 25),           // Bf1-b5
            (8, 16),            // a7-a6
        ];
        let mut tree = tree;
        tree.select(1);
        for (index, pair) in expected.drain(..).enumerate() {
            tree.select(index + 1);
            assert_eq!(last_move_squares(&tree), Some(pair));
            let _ = pair;
        }
        let mut castle = Tree::from_fen("r3k2r/8/8/8/8/8/8/R3K2R w KQkq - 0 1").unwrap();
        castle.play("e1g1").unwrap();
        assert_eq!(last_move_squares(&castle), Some((60, 62)));
        let mut en_passant = Tree::from_fen("4k3/8/8/3pP3/8/8/8/4K3 w - d6 0 1").unwrap();
        en_passant.play("e5d6").unwrap();
        assert_eq!(last_move_squares(&en_passant), Some((28, 19)));
    }

    #[gpui::test]
    fn launch_actions_open_pgn_files_and_report_bad_links(cx: &mut gpui::TestAppContext) {
        let dir = crate::canonical_tempdir().unwrap();
        let pgn = dir.path().join("cli game.pgn");
        std::fs::write(&pgn, "[Event \"CLI\"]\n\n1. d4 d5 *").unwrap();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        // On Windows the canonical path is `\\?\C:\...`, the URL `file:///C:/...`.
        let text = pgn.display().to_string();
        let text = text.trim_start_matches(r"\\?\").replace('\\', "/");
        let url = format!(
            "file:///{}",
            text.trim_start_matches('/').replace(' ', "%20")
        );
        let actions = launch::parse_launch_args(&[std::ffi::OsString::from(url)], dir.path());
        workspace.update(cx, |view, cx| {
            view.handle_launch_actions(actions, cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
            assert_eq!(
                std::fs::canonicalize(view.recent.first().unwrap()).unwrap(),
                pgn
            );
            assert_eq!(
                view.documents[view.game].read(cx).path.as_deref(),
                Some(pgn.as_path())
            );

            // Invalid deep links surface a message instead of opening anything.
            let bad = launch::parse_urls(&[format!("{}://import", brand::DEEP_LINK_SCHEMES[0])]);
            view.handle_launch_actions(bad, cx);
            assert!(view.message.contains("No URL parameter"));
            assert_eq!(view.documents.len(), 2);
        });
    }

    #[gpui::test]
    fn analysis_moves_navigation_and_settings_preview_play_sounds(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (player, played, clock) = sound::recording_player();
        player.set_collection("piano");
        let player_for_view = Arc::clone(&player);
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = test_workspace(cx);
            view.set_sound(player_for_view);
            view.preferences.sound_collection = "piano".into();
            view.preferences.sound_volume = 0.8;
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.play("e4", cx);
            clock.advance(Duration::from_millis(100));
            view.play("d5", cx);
            clock.advance(Duration::from_millis(100));
            view.play("exd5", cx);
        });
        {
            let played = played.lock().unwrap();
            assert_eq!(played.len(), 3);
            assert_eq!(played[0].kind, ec_sound::SoundKind::Move);
            assert_eq!(played[1].kind, ec_sound::SoundKind::Move);
            assert_eq!(played[2].kind, ec_sound::SoundKind::Capture);
            assert_eq!(played[2].collection, "piano");
            assert_eq!(played[2].volume, 0.8);
        }
        // Navigating back has no sound; forward (Right) plays the destination cue.
        played.lock().unwrap().clear();
        workspace.update(cx, |view, cx| {
            view.navigate(
                |tree| {
                    tree.select(0);
                },
                cx,
            );
        });
        clock.advance(Duration::from_millis(100));
        cx.simulate_keystrokes("right");
        cx.run_until_parked();
        assert_eq!(played.lock().unwrap().len(), 1);
        assert_eq!(played.lock().unwrap()[0].kind, ec_sound::SoundKind::Move);
        clock.advance(Duration::from_millis(100));
        cx.simulate_keystrokes("left");
        cx.run_until_parked();
        assert_eq!(played.lock().unwrap().len(), 1);

        // Settings → Sound collection preview + persistence in memory.
        cx.simulate_keystrokes(shortcut!(","));
        cx.run_until_parked();
        let sound_section = cx.debug_bounds("settings-section-sound").unwrap().center();
        cx.simulate_click(sound_section, Default::default());
        cx.run_until_parked();
        clock.advance(Duration::from_millis(100));
        let chip = cx
            .debug_bounds("settings-sound-collection-lisp")
            .unwrap()
            .center();
        cx.simulate_click(chip, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert_eq!(view.preferences.sound_collection, "lisp");
        });
        assert_eq!(player.collection(), "lisp");
        assert_eq!(played.lock().unwrap().len(), 2);
        assert_eq!(played.lock().unwrap()[1].collection, "lisp");
        assert_eq!(played.lock().unwrap()[1].kind, ec_sound::SoundKind::Move);

        // Slider click maps across the 220px track (center ~50%).
        clock.advance(Duration::from_millis(100));
        let bounds = cx.debug_bounds("settings-sound-volume").unwrap();
        let track = gpui::point(bounds.origin.x + px(114.), bounds.origin.y + px(12.));
        cx.simulate_click(track, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert!(
                (view.preferences.sound_volume - 0.52).abs() < 0.06,
                "volume was {}",
                view.preferences.sound_volume
            );
        });
        assert!((player.volume() - 0.52).abs() < 0.06);
        assert_eq!(played.lock().unwrap().len(), 3);

        // Keyboard operation: Left/Right adjust by 5% when the slider is focused.
        let focused =
            cx.update(|window, cx| workspace.read(cx).sound_volume_focus.is_focused(window));
        eprintln!("slider focused after click: {focused}");
        let before_key = workspace.read_with(cx, |view, _| view.preferences.sound_volume);
        clock.advance(Duration::from_millis(100));
        cx.simulate_keystrokes("left");
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert!(
                (view.preferences.sound_volume - (before_key - 0.05)).abs() < 0.02,
                "volume after Left was {} (before {before_key})",
                view.preferences.sound_volume
            );
        });
        cx.simulate_keystrokes("home");
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert_eq!(view.preferences.sound_volume, 0.0);
        });
    }

    #[gpui::test]
    fn settings_search_filters_rows(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.simulate_keystrokes(shortcut!(","));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.settings_search
                .update(cx, |field, cx| field.set_text("notation".into(), cx));
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("settings-notation-symbols").is_some());
        workspace.update(cx, |view, cx| {
            view.settings_search
                .update(cx, |field, cx| field.set_text("zzzz".into(), cx));
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("settings-notation-symbols").is_none());
    }
    #[gpui::test]
    fn alt_and_ctrl_number_selects_tabs(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.play("e4", cx));
        cx.simulate_keystrokes(shortcut!("n"));
        cx.run_until_parked();
        cx.simulate_keystrokes(shortcut!("n"));
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.documents.len(), 3));
        cx.simulate_keystrokes("alt-2");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.game, 1));
        cx.simulate_keystrokes("ctrl-9");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.game, 2));
        cx.simulate_keystrokes("ctrl-1");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.game, 0));
        cx.simulate_keystrokes("alt-8");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.game, 2));
        cx.simulate_keystrokes("ctrl-tab");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.game, 0));
        cx.simulate_keystrokes("ctrl-shift-tab");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.game, 2));
    }

    #[gpui::test]
    fn drag_and_drop_opens_pgn_files_and_ignores_other_paths(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let dir = crate::canonical_tempdir().unwrap();
        let pgn = dir.path().join("dropped.pgn");
        std::fs::write(&pgn, "[White \"Alice\"]\n[Black \"Bob\"]\n\n1. d4 d5 *").unwrap();
        let txt = dir.path().join("notes.txt");
        std::fs::write(&txt, "not a game").unwrap();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = test_workspace(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        let position = cx.debug_bounds("e2").unwrap().center();
        // Dropping a non-PGN file is ignored.
        cx.simulate_event(gpui::FileDropEvent::Entered {
            position,
            paths: gpui::ExternalPaths(vec![txt.clone()].into()),
        });
        cx.simulate_event(gpui::FileDropEvent::Submit { position });
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.documents.len(), 1));
        // Dropping a PGN opens it in a new tab (and ignores the other file).
        cx.simulate_event(gpui::FileDropEvent::Entered {
            position,
            paths: gpui::ExternalPaths(vec![pgn.clone(), txt.clone()].into()),
        });
        cx.simulate_event(gpui::FileDropEvent::Submit { position });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
            assert_eq!(
                view.documents[view.game].read(cx).path.as_deref(),
                Some(pgn.as_path())
            );
        });
    }

    #[gpui::test]
    fn window_state_attaches_and_records_bounds(cx: &mut gpui::TestAppContext) {
        let dir = crate::canonical_tempdir().unwrap();
        let profile = dir.path().to_path_buf();
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            view.attach_window_state(window, cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert!(view.window_state.is_some());
            let state = view.window_state.unwrap();
            assert!(state.width > 0. && state.height > 0.);
            crate::window_state::save_to_dir(dir.path(), &state).unwrap();
        });
        let saved = crate::window_state::load_from_dir(dir.path()).unwrap();
        assert_eq!(
            saved.width,
            workspace.read_with(cx, |view, _| view.window_state.unwrap().width)
        );
    }
}
