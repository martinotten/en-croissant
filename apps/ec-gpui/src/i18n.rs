//! Self-contained translation catalog for the GPUI desktop client.

/// Languages available in the UI, in Settings order. The first entry is the
/// fallback language; every React/Tauri catalog is included.
pub use ec_i18n::LANGUAGES;

// All windows share the preview language. Rendering and dialog creation
// happen on the GPUI thread; service and engine messages remain untouched.
thread_local! {
    static LOCALE: std::cell::Cell<&'static str> = const { std::cell::Cell::new("en-US") };
}

pub fn activate(locale: &str) {
    LOCALE.set(
        ec_i18n::canonical_tag(locale)
            .or_else(|| {
                // Unknown tags keep the English fallback instead of panicking.
                ec_i18n::canonical_tag(language(locale))
            })
            .unwrap_or("en-US"),
    );
}

/// Active locale tag (canonical catalog tag or `en-US`).
#[allow(dead_code)]
pub fn current_locale() -> &'static str {
    LOCALE.get()
}

fn base_language(locale: &str) -> &str {
    language(locale)
}

/// True when the active locale is one of the GPUI German/French tables that
/// can supply translations for preview-only strings.
fn gpui_base(locale: &str) -> Option<&'static str> {
    match base_language(locale).to_ascii_lowercase().as_str() {
        "de" => Some("de"),
        "fr" => Some("fr"),
        _ => None,
    }
}

fn static_source(source: &'static str) -> &'static str {
    let locale = LOCALE.get();
    if locale == "en-US" {
        return source;
    }
    // React catalogs cover all 16 languages (including en-GB).
    if let Some(translated) = ec_i18n::translate_english(locale, source) {
        return translated;
    }
    if let Some(base) = gpui_base(locale) {
        if let Some((key, _)) = EN.iter().find(|(_, value)| *value == source) {
            return tr(locale, key);
        }
        for &(en, de, fr) in fallback_pairs() {
            if en == source {
                return if base == "de" { de } else { fr };
            }
        }
    }
    // Other locales only translate React catalog strings; GPUI-only keys fall
    // back to English.
    source
}

fn lookup_de_fr(base: &str, key: &'static str) -> Option<&'static str> {
    if base == "de" {
        lookup(DE, key)
    } else if base == "fr" {
        lookup(FR, key)
    } else {
        None
    }
}

pub fn text(source: &'static str) -> &'static str {
    static_source(source)
}

/// Dynamic-string variant of [`text`] used by controls whose label is not a
/// compile-time literal (for example engine option names).
pub fn text_owned(source: &str) -> String {
    let locale = LOCALE.get();
    if locale == "en-US" {
        return source.to_string();
    }
    if let Some(translated) = ec_i18n::translate_english(locale, source) {
        return translated.to_string();
    }
    if let Some(base) = gpui_base(locale) {
        if let Some((key, _)) = EN.iter().find(|(_, value)| *value == source) {
            return lookup_de_fr(base, key).unwrap_or(source).to_string();
        }
        for &(en, de, fr) in fallback_pairs() {
            if en == source {
                return if base == "de" { de } else { fr }.to_string();
            }
        }
    }
    source.to_string()
}

fn fallback_pairs() -> &'static [(&'static str, &'static str, &'static str)] {
    &[
        // Application menu (native macOS + in-app fallback).
        (
            "Application menu",
            "Anwendungsmenü",
            "Menu de l’application",
        ),
        ("Application Menu", "Anwendungsmenü", "Menu Application"),
        ("Settings...", "Einstellungen...", "Paramètres..."),
        (
            "No games in file",
            "Keine Partien in der Datei",
            "Aucune partie dans le fichier",
        ),
        ("Update", "Aktualisieren", "Mettre à jour"),
        // Info panel / game metadata editing and FIDE lookup.
        ("Untitled", "Unbenannt", "Sans titre"),
        ("Unknown Elo", "Elo unbekannt", "Elo inconnu"),
        ("Unknown ELO", "Unbekanntes ELO", "ELO inconnu"),
        ("Unknown Event", "Ereignis unbekannt", "Événement inconnu"),
        ("Unknown Site", "Ort unbekannt", "Lieu inconnu"),
        ("Site", "Ort", "Lieu"),
        ("TimeControl", "Zeitkontrolle", "Cadence"),
        ("Opening for", "Eröffnung für", "Ouverture pour"),
        ("Orientation", "Ausrichtung", "Orientation"),
        (
            "Invalid date — use YYYY.MM.DD",
            "Ungültiges Datum – bitte JJJJ.MM.TT verwenden",
            "Date invalide – utilisez AAAA.MM.JJ",
        ),
        (
            "Could not update game info",
            "Partieinformationen konnten nicht aktualisiert werden",
            "Impossible de mettre à jour les informations de la partie",
        ),
        ("Invalid PGN", "Ungültiges PGN", "PGN invalide"),
        ("PGN is empty", "PGN ist leer", "Le PGN est vide"),
        ("Enter FEN", "FEN eingeben", "Saisir un FEN"),
        ("FEN search", "FEN-Suche", "Recherche FEN"),
        ("1 game", "1 Partie", "1 partie"),
        ("games", "Partien", "parties"),
        (
            "Reloaded {path}",
            "Neu geladen: {path}",
            "Rechargé : {path}",
        ),
        (
            "Save or discard changes before reloading the file.",
            "Speichern oder verwerfen Sie Änderungen, bevor Sie die Datei neu laden.",
            "Enregistrez ou abandonnez les modifications avant de recharger le fichier.",
        ),
        (
            "Updated game from PGN",
            "Partie aus PGN aktualisiert",
            "Partie mise à jour depuis le PGN",
        ),
        ("Update PGN", "PGN aktualisieren", "Mettre à jour le PGN"),
        ("Loading…", "Lädt…", "Chargement…"),
        (
            "There was an error searching for {name}",
            "Fehler bei der Suche nach {name}",
            "Erreur lors de la recherche de {name}",
        ),
        ("Born {year}", "Geboren {year}", "Né en {year}"),
        ("FIDE profile", "FIDE-Profil", "Profil FIDE"),
        ("Saving…", "Speichern…", "Enregistrement…"),
        ("Saved {path}", "Gespeichert: {path}", "Enregistré : {path}"),
        (
            "Save failed: {error}",
            "Speichern fehlgeschlagen: {error}",
            "Échec de l’enregistrement : {error}",
        ),
        (
            "The file changed on disk",
            "Die Datei wurde auf der Festplatte geändert",
            "Le fichier a été modifié sur le disque",
        ),
        (
            "{path} was modified outside En Croissant. Overwrite it with your changes?",
            "{path} wurde außerhalb von En Croissant geändert. Mit deinen Änderungen überschreiben?",
            "{path} a été modifié en dehors d’En Croissant. L’écraser avec vos modifications ?",
        ),
        (
            "Read-only file",
            "Schreibgeschützte Datei",
            "Fichier en lecture seule",
        ),
        (
            "This file is read-only. Use Save As to save a copy.",
            "Diese Datei ist schreibgeschützt. Verwende Speichern unter, um eine Kopie zu speichern.",
            "Ce fichier est en lecture seule. Utilisez Enregistrer sous pour enregistrer une copie.",
        ),
        (
            "{path} is read-only. Use Save As to save a copy.",
            "{path} ist schreibgeschützt. Verwende Speichern unter, um eine Kopie zu speichern.",
            "{path} est en lecture seule. Utilisez Enregistrer sous pour enregistrer une copie.",
        ),
        (
            "Unsupported text encoding",
            "Nicht unterstützte Textkodierung",
            "Encodage de texte non pris en charge",
        ),
        (
            "This file's text encoding cannot represent this game. Use Save As to save a copy.",
            "Die Textkodierung dieser Datei kann diese Partie nicht darstellen. Verwende Speichern unter, um eine Kopie zu speichern.",
            "L’encodage de ce fichier ne peut pas représenter cette partie. Utilisez Enregistrer sous pour enregistrer une copie.",
        ),
        (
            "{path} is stored in a legacy text encoding that cannot represent some characters in this game. Use Save As to save a copy in UTF-8.",
            "{path} ist in einer älteren Textkodierung gespeichert, die einige Zeichen dieser Partie nicht darstellen kann. Verwende Speichern unter, um eine Kopie in UTF-8 zu speichern.",
            "{path} est enregistré dans un encodage de texte ancien qui ne peut pas représenter certains caractères de cette partie. Utilisez Enregistrer sous pour enregistrer une copie en UTF-8.",
        ),
        ("Overwrite", "Überschreiben", "Écraser"),
        ("Save As…", "Speichern unter…", "Enregistrer sous…"),
        (
            "Could not save session: {error}",
            "Sitzung konnte nicht gespeichert werden: {error}",
            "Impossible d’enregistrer la session : {error}",
        ),
        (
            "Saved tabs could not be read: {error}",
            "Gespeicherte Tabs konnten nicht gelesen werden: {error}",
            "Impossible de lire les onglets enregistrés : {error}",
        ),
        (
            "Saved tabs could not be read. Moved the damaged file to {file}.",
            "Gespeicherte Tabs konnten nicht gelesen werden. Die beschädigte Datei wurde nach {file} verschoben.",
            "Impossible de lire les onglets enregistrés. Le fichier endommagé a été déplacé vers {file}.",
        ),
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
        ("Clear history", "Verlauf löschen", "Effacer l’historique"),
        ("Engine library", "Engines", "Moteurs"),
        ("New game", "Neue Partie", "Nouvelle partie"),
        (
            "Evaluate main line",
            "Hauptvariante analysieren",
            "Analyser la ligne principale",
        ),
        ("Cancel report", "Analyse abbrechen", "Annuler l’analyse"),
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
        ("Pawn", "Bauer", "Pion"),
        ("King", "König", "Roi"),
        ("Clear data", "Daten löschen", "Effacer les données"),
        (
            "All saved data cleared.",
            "Alle gespeicherten Daten wurden gelöscht.",
            "Toutes les données enregistrées ont été effacées.",
        ),
        (
            "Opened logs at {path}",
            "Protokolle geöffnet: {path}",
            "Journaux ouverts dans {path}",
        ),
        (
            "Profile directory unavailable",
            "Profilverzeichnis nicht verfügbar",
            "Répertoire de profil indisponible",
        ),
        ("GPUI version", "GPUI-Version", "Version GPUI"),
        (
            "Operating system",
            "Betriebssystem",
            "Système d’exploitation",
        ),
        (
            "Could not save changes. Please try again.",
            "Änderungen konnten nicht gespeichert werden. Bitte versuchen Sie es erneut.",
            "Impossible d’enregistrer les modifications. Veuillez réessayer.",
        ),
        (
            "Unsaved Changes",
            "Ungespeicherte Änderungen",
            "Modifications non enregistrées",
        ),
        (
            "You have unsaved changes. Do you want to save them before closing?",
            "Sie haben ungespeicherte Änderungen. Möchten Sie sie vor dem Schließen speichern?",
            "Vous avez des modifications non enregistrées. Voulez-vous les enregistrer avant de fermer ?",
        ),
        (
            "Close Without Saving",
            "Ohne Speichern schließen",
            "Fermer sans enregistrer",
        ),
        (
            "Save and Close",
            "Speichern und schließen",
            "Enregistrer et fermer",
        ),
        (
            "You have unsaved changes. Do you want to save them before switching games?",
            "Sie haben ungespeicherte Änderungen. Möchten Sie sie vor dem Partiewechsel speichern?",
            "Vous avez des modifications non enregistrées. Voulez-vous les enregistrer avant de changer de partie ?",
        ),
        (
            "Discard Changes",
            "Änderungen verwerfen",
            "Abandonner les modifications",
        ),
        (
            "Save and Switch",
            "Speichern und wechseln",
            "Enregistrer et changer",
        ),
        (
            "Are you sure you want to clear all saved data?",
            "Möchten Sie wirklich alle gespeicherten Daten löschen?",
            "Voulez-vous vraiment effacer toutes les données enregistrées ?",
        ),
        (
            "Playing tabs can't be duplicated.",
            "Gespielte Registerkarten können nicht dupliziert werden.",
            "Les onglets de partie ne peuvent pas être dupliqués.",
        ),
        (
            "PGN copied to clipboard.",
            "PGN in die Zwischenablage kopiert.",
            "PGN copié dans le presse-papiers.",
        ),
        (
            "Engines enabled for this tab.",
            "Engines für diesen Tab aktiviert.",
            "Moteurs activés pour cet onglet.",
        ),
        (
            "Engines paused for this tab.",
            "Engines für diesen Tab pausiert.",
            "Moteurs mis en pause pour cet onglet.",
        ),
        ("Duplicate Tab", "Tab duplizieren", "Dupliquer l’onglet"),
        ("Rename Tab", "Tab umbenennen", "Renommer l’onglet"),
        ("Close Tab", "Tab schließen", "Fermer l’onglet"),
        ("Tab", "Tab", "Onglet"),
        (
            "Please enter a name",
            "Bitte einen Namen eingeben",
            "Veuillez saisir un nom",
        ),
        (
            "Repertoire name",
            "Name des Repertoires",
            "Nom du répertoire",
        ),
        ("Open logs", "Protokolle öffnen", "Ouvrir les journaux"),
        (
            "Logs, About and saved data",
            "Protokolle, Über und gespeicherte Daten",
            "Journaux, À propos et données enregistrées",
        ),
        (
            "Version and operating system information",
            "Versions- und Betriebssysteminformationen",
            "Informations sur la version et le système",
        ),
        (
            "Open the app log file",
            "Protokolldatei der App öffnen",
            "Ouvrir le fichier journal de l’application",
        ),
        (
            "Remove saved preferences, tabs and engine settings",
            "Gespeicherte Einstellungen, Tabs und Engines entfernen",
            "Supprimer les préférences, onglets et réglages de moteurs enregistrés",
        ),
        ("Rename tab", "Tab umbenennen", "Renommer l’onglet"),
        ("Go to start", "Zum Anfang", "Aller au début"),
        ("Go to end", "Zum Ende", "Aller à la fin"),
        ("Cycle focus", "Fokus wechseln", "Changer de focus"),
        (
            "Board setup",
            "Brettaufstellung",
            "Configuration de l’échiquier",
        ),
        ("Game report", "Partiebericht", "Rapport de partie"),
        (
            "Split / compare",
            "Teilen / vergleichen",
            "Scinder / comparer",
        ),
        ("Back / cancel", "Zurück / abbrechen", "Retour / annuler"),
        ("Open file", "Datei öffnen", "Ouvrir un fichier"),
        ("Quit", "Beenden", "Quitter"),
        (
            "New from clipboard FEN",
            "Neu aus FEN-Zwischenablage",
            "Nouveau depuis FEN du presse-papiers",
        ),
        ("Copy FEN", "FEN kopieren", "Copier le FEN"),
        (
            "Promote variation",
            "Variante vorziehen",
            "Promouvoir la variante",
        ),
        ("Export SVG", "SVG exportieren", "Exporter en SVG"),
        ("Export PNG", "PNG exportieren", "Exporter en PNG"),
        ("Reset all", "Alle zurücksetzen", "Tout réinitialiser"),
        (
            "Press shortcut…",
            "Tastenkürzel drücken…",
            "Appuyez sur le raccourci…",
        ),
        ("Unassigned", "Nicht belegt", "Non attribué"),
        (
            "Click Change, then press a key combination. Esc cancels capture. Shortcut changes apply immediately.",
            "Klicke auf Ändern und drücke eine Tastenkombination. Esc bricht ab. Änderungen gelten sofort.",
            "Cliquez sur Modifier puis appuyez sur une combinaison. Échap annule. Les modifications s’appliquent immédiatement.",
        ),
        ("Retry", "Erneut versuchen", "Réessayer"),
        (
            "Add from file…",
            "Aus Datei hinzufügen…",
            "Ajouter depuis un fichier…",
        ),
        (
            "Couldn't load the list of downloads",
            "Liste der Downloads konnte nicht geladen werden",
            "Impossible de charger la liste des téléchargements",
        ),
        (
            "Download failed",
            "Download fehlgeschlagen",
            "Échec du téléchargement",
        ),
        (
            "Engine handshake failed",
            "Engine-Handshake fehlgeschlagen",
            "Échec de la négociation du moteur",
        ),
        ("Engine added", "Engine hinzugefügt", "Moteur ajouté"),
        // New-tab chooser cards and recent files (React NewTabHome).
        ("just now", "gerade eben", "à l’instant"),
        (
            "Choose an action or open a recent file · Esc returns to the board",
            "Aktion wählen oder zuletzt verwendete Datei öffnen · Esc kehrt zum Brett zurück",
            "Choisissez une action ou ouvrez un fichier récent · Échap revient à l’échiquier",
        ),
        (
            "{minutes}m ago",
            "vor {minutes} Min.",
            "il y a {minutes} min",
        ),
        ("{hours}h ago", "vor {hours} Std.", "il y a {hours} h"),
        ("{days}d ago", "vor {days} Tagen", "il y a {days} j"),
        // Analysis panel, report chart, notation header and logs (React).
        ("Starting Position", "Startstellung", "Position initiale"),
        ("Enable WDL", "WDL aktivieren", "Activer WDL"),
        ("Save PGN", "PGN speichern", "Enregistrer le PGN"),
        ("Flip Board", "Brett drehen", "Retourner l’échiquier"),
        (
            "Checking for updates…",
            "Updates werden gesucht…",
            "Recherche de mises à jour…",
        ),
        (
            "You are up to date",
            "Sie sind auf dem neuesten Stand",
            "Vous êtes à jour",
        ),
        (
            "Version {version} available",
            "Version {version} verfügbar",
            "Version {version} disponible",
        ),
        (
            "Open release page",
            "Release-Seite öffnen",
            "Ouvrir la page de version",
        ),
        (
            "Update check failed",
            "Updateprüfung fehlgeschlagen",
            "Échec de la vérification des mises à jour",
        ),
        (
            "Resize analysis panels",
            "Analysebereiche in der Größe ändern",
            "Redimensionner les panneaux d’analyse",
        ),
        ("Play again", "Erneut spielen", "Rejouer"),
        ("Saved game", "Gespeicherte Partie", "Partie enregistrée"),
        ("Piece", "Figur", "Pièce"),
        ("Clear square", "Feld leeren", "Effacer la case"),
        (
            "Click a board square to place the selected piece",
            "Klicken Sie auf ein Brettfeld, um die ausgewählte Figur zu setzen",
            "Cliquez sur une case de l’échiquier pour placer la pièce sélectionnée",
        ),
        (
            "Filter logs...",
            "Protokolle filtern…",
            "Filtrer les journaux…",
        ),
        (
            "Refresh logs",
            "Protokolle aktualisieren",
            "Actualiser les journaux",
        ),
        (
            "Export logs",
            "Protokolle exportieren",
            "Exporter les journaux",
        ),
        (
            "No logs available yet",
            "Noch keine Protokolle verfügbar",
            "Aucun journal disponible pour le moment",
        ),
        (
            "No logs match the current filter",
            "Keine Protokolle entsprechen dem aktuellen Filter",
            "Aucun journal ne correspond au filtre actuel",
        ),
        (
            "Value must be a positive number",
            "Wert muss eine positive Zahl sein",
            "La valeur doit être un nombre positif",
        ),
        (
            "Report failed",
            "Bericht fehlgeschlagen",
            "Échec du rapport",
        ),
        (
            "Analysis cancelled",
            "Analyse abgebrochen",
            "Analyse annulée",
        ),
        ("Engine error", "Engine-Fehler", "Erreur du moteur"),
        (
            "Engine disconnected",
            "Engine getrennt",
            "Moteur déconnecté",
        ),
        (
            "Engine handshake timed out",
            "Engine-Handshake abgelaufen",
            "Délai de négociation du moteur dépassé",
        ),
        ("Open Engines", "Engines öffnen", "Ouvrir les moteurs"),
        ("Color", "Farbe", "Couleur"),
        (
            "Player's username",
            "Benutzername des Spielers",
            "Nom d'utilisateur du joueur",
        ),
        ("Select color", "Farbe wählen", "Choisir la couleur"),
        ("Sides", "Seiten", "Côtés"),
        ("Game end", "Partieende", "Fin de partie"),
        ("Total", "Gesamt", "Total"),
        ("Unrated", "Nicht bewertet", "Non classé"),
        ("matches", "Partien", "correspondances"),
        ("Searching…", "Suche…", "Recherche…"),
        ("Users", "Benutzer", "Utilisateurs"),
        ("Network access", "Netzwerkzugriff", "Accès réseau"),
        (
            "Board recognition model",
            "Brett-Erkennungsmodell",
            "Modèle de reconnaissance de l’échiquier",
        ),
        (
            "Optional ChessQ model for reading pieces from a board image (63 MB)",
            "Optionales ChessQ-Modell zum Erkennen von Figuren auf einem Brettbild (63 MB)",
            "Modèle ChessQ facultatif pour lire les pièces d’une image d’échiquier (63 Mo)",
        ),
        ("Downloading…", "Wird heruntergeladen…", "Téléchargement…"),
        ("Not installed", "Nicht installiert", "Non installé"),
        ("Source", "Quelle", "Source"),
        ("License", "Lizenz", "Licence"),
        (
            "Notice and license",
            "Hinweis und Lizenz",
            "Avis et licence",
        ),
        (
            "Board image recognition converts a picture of a chess board into a position. The optional ChessQ model is not bundled with the app.",
            "Die Brettbild-Erkennung wandelt ein Bild eines Schachbretts in eine Stellung um. Das optionale ChessQ-Modell ist nicht in die App eingebunden.",
            "La reconnaissance d’image d’échiquier convertit une photo d’échiquier en position. Le modèle ChessQ facultatif n’est pas fourni avec l’application.",
        ),
        (
            "It is 63 MB and licensed under PolyForm Noncommercial 1.0.0. This project is non-commercial.",
            "Es ist 63 MB groß und steht unter der Lizenz PolyForm Noncommercial 1.0.0. Dieses Projekt ist nicht kommerziell.",
            "Il pèse 63 Mo et est sous licence PolyForm Noncommercial 1.0.0. Ce projet est non commercial.",
        ),
        (
            "NOTICE-ChessQ, LICENSE-ChessQ and LICENSE-DINOv2 are written next to the installed model.",
            "NOTICE-ChessQ, LICENSE-ChessQ und LICENSE-DINOv2 werden neben dem installierten Modell abgelegt.",
            "NOTICE-ChessQ, LICENSE-ChessQ et LICENSE-DINOv2 sont écrits à côté du modèle installé.",
        ),
        (
            "Network access is disabled in Settings. Enable it to download the board recognition model.",
            "Der Netzwerkzugriff ist in den Einstellungen deaktiviert. Aktiviere ihn, um das Brett-Erkennungsmodell herunterzuladen.",
            "L’accès réseau est désactivé dans les paramètres. Activez-le pour télécharger le modèle de reconnaissance de l’échiquier.",
        ),
        (
            "Board recognition model already exists.",
            "Das Brett-Erkennungsmodell ist bereits vorhanden.",
            "Le modèle de reconnaissance de l’échiquier existe déjà.",
        ),
        (
            "Board recognition model failed SHA-256 verification.",
            "Das Brett-Erkennungsmodell hat die SHA-256-Prüfung nicht bestanden.",
            "Le modèle de reconnaissance de l’échiquier a échoué à la vérification SHA-256.",
        ),
        (
            "Board recognition model has the wrong size.",
            "Das Brett-Erkennungsmodell hat die falsche Größe.",
            "Le modèle de reconnaissance de l’échiquier a une taille incorrecte.",
        ),
        (
            "Board recognition model download failed",
            "Download des Brett-Erkennungsmodells fehlgeschlagen",
            "Échec du téléchargement du modèle de reconnaissance de l’échiquier",
        ),
        (
            "Failed to remove board recognition model",
            "Brett-Erkennungsmodell konnte nicht entfernt werden",
            "Impossible de supprimer le modèle de reconnaissance de l’échiquier",
        ),
        (
            "No preview release has been published yet",
            "Es wurde noch keine Vorschauversion veröffentlicht",
            "Aucune version préliminaire n’a encore été publiée",
        ),
        (
            "Network access is off",
            "Netzwerkzugriff ist ausgeschaltet",
            "L’accès réseau est désactivé",
        ),
        (
            "Reference database",
            "Referenzdatenbank",
            "Base de données de référence",
        ),
        (
            "Network access is disabled in Settings.",
            "Der Netzwerkzugriff ist in den Einstellungen deaktiviert.",
            "L'accès réseau est désactivé dans les paramètres.",
        ),
        (
            "Operation cancelled",
            "Vorgang abgebrochen",
            "Opération annulée",
        ),
        (
            "Invalid ELO range",
            "Ungültiger ELO-Bereich",
            "Plage ELO invalide",
        ),
        (
            "The start date must be before the end date.",
            "Das Startdatum muss vor dem Enddatum liegen.",
            "La date de début doit précéder la date de fin.",
        ),
        (
            "Use dates in YYYY-MM-DD format.",
            "Bitte Datum im Format JJJJ-MM-TT verwenden.",
            "Utilisez des dates au format AAAA-MM-JJ.",
        ),
        (
            "Could not load game",
            "Partie konnte nicht geladen werden",
            "Impossible de charger la partie",
        ),
        (
            "Database settings invalid",
            "Datenbankeinstellungen ungültig",
            "Paramètres de base de données invalides",
        ),
        (
            "Database storage error",
            "Fehler beim Speichern der Datenbank",
            "Erreur de stockage de la base de données",
        ),
        (
            "Allow online requests to Lichess and other services",
            "Online-Anfragen an Lichess und andere Dienste erlauben",
            "Autoriser les requêtes en ligne vers Lichess et d'autres services",
        ),
        // Stream A analysis panel / annotate / tablebase preview-only strings.
        (
            "Check the opponent's threat",
            "Drohung des Gegners prüfen",
            "Vérifier la menace adverse",
        ),
        (
            "Pause engine",
            "Engine pausieren",
            "Mettre le moteur en pause",
        ),
        ("Start engine", "Engine starten", "Démarrer le moteur"),
        ("Kill engine", "Engine beenden", "Arrêter le moteur"),
        ("Engine selection", "Engine-Auswahl", "Sélection du moteur"),
        ("Go mode", "Suchmodus", "Mode de recherche"),
        (
            "Game is over",
            "Die Partie ist beendet",
            "La partie est terminée",
        ),
        (
            "Invalid position: {error}",
            "Ungültige Stellung: {error}",
            "Position invalide : {error}",
        ),
        ("Eval", "Bewertung", "Évaluation"),
        ("More", "Mehr", "Plus"),
        ("More glyphs", "Mehr Symbole", "Plus de symboles"),
        ("Hide more glyphs", "Weniger Symbole", "Moins de symboles"),
        (
            "Not in cloud database",
            "Nicht in der Cloud-Datenbank",
            "Absent de la base de données cloud",
        ),
        (
            "Pin above notation",
            "Über der Notation anheften",
            "Épingler au-dessus de la notation",
        ),
        (
            "Unpin from notation",
            "Von der Notation lösen",
            "Détacher de la notation",
        ),
        ("Unpin engine", "Engine lösen", "Détacher le moteur"),
        ("Game over", "Partie beendet", "Partie terminée"),
        // Import dialog, position/Scoutfish search, player profiles.
        ("game", "Partie", "partie"),
        ("dates", "Daten", "dates"),
        (
            "Select PGN file",
            "PGN-Datei auswählen",
            "Choisir un fichier PGN",
        ),
        (
            "Could not read file",
            "Datei konnte nicht gelesen werden",
            "Impossible de lire le fichier",
        ),
        (
            "Enter a PGN or select a PGN file",
            "PGN eingeben oder PGN-Datei auswählen",
            "Saisissez un PGN ou sélectionnez un fichier PGN",
        ),
        ("Enter a FEN", "FEN eingeben", "Saisissez une FEN"),
        ("Clear position", "Position löschen", "Effacer la position"),
        ("Edit board", "Brett bearbeiten", "Modifier l’échiquier"),
        ("Hide board", "Brett ausblenden", "Masquer l’échiquier"),
        (
            "Invalid board pattern. Editing starts from an empty board.",
            "Ungültiges Brettmuster. Die Bearbeitung beginnt auf einem leeren Brett.",
            "Motif d’échiquier invalide. L’édition repart d’un échiquier vide.",
        ),
        ("Query Mode", "Abfragemodus", "Mode de requête"),
        ("Add Step", "Schritt hinzufügen", "Ajouter une étape"),
        ("Add rule", "Regel hinzufügen", "Ajouter une règle"),
        ("Remove rule", "Regel entfernen", "Supprimer la règle"),
        (
            "Remove condition",
            "Bedingung entfernen",
            "Supprimer la condition",
        ),
        (
            "Duplicate rule type",
            "Doppelter Regeltyp",
            "Type de règle en double",
        ),
        (
            "Each rule type can appear only once.",
            "Jeder Regeltyp darf nur einmal vorkommen.",
            "Chaque type de règle ne peut apparaître qu’une fois.",
        ),
        (
            "Per step, remove or change the highlighted duplicates.",
            "Entferne oder ändere die markierten Duplikate pro Schritt.",
            "Supprimez ou modifiez les doublons surlignés par étape.",
        ),
        (
            "In Simple mode, remove or change the highlighted duplicates.",
            "Entferne oder ändere im Einfach-Modus die markierten Duplikate.",
            "En mode Simple, supprimez ou modifiez les doublons surlignés.",
        ),
        (
            "Matches any position",
            "Passt auf jede Stellung",
            "Correspond à toute position",
        ),
        ("Quiet move", "Ruhiger Zug", "Coup calme"),
        ("Clear All", "Alles löschen", "Tout effacer"),
        ("Show Query", "Abfrage anzeigen", "Afficher la requête"),
        ("Hide Query", "Abfrage ausblenden", "Masquer la requête"),
        ("Query Preview", "Abfragevorschau", "Aperçu de la requête"),
        ("Apply Search", "Suche anwenden", "Appliquer la recherche"),
        ("Step", "Schritt", "Étape"),
        ("rule", "Regel", "règle"),
        ("rules", "Regeln", "règles"),
        ("Plies", "Halbzüge", "Demi-coups"),
        ("PGN game", "PGN-Partie", "Partie PGN"),
        ("Federation", "Verband", "Fédération"),
        ("7 days", "7 Tage", "7 jours"),
        ("30 days", "30 Tage", "30 jours"),
        ("90 days", "90 Tage", "90 jours"),
        (
            "Ratings from games",
            "Wertungen aus Partien",
            "Classements issus des parties",
        ),
        (
            "Saved to collection",
            "In Sammlung gespeichert",
            "Enregistré dans la collection",
        ),
        ("Alias renamed", "Alias umbenannt", "Alias renommé"),
        ("Decrease", "Verringern", "Diminuer"),
        ("Increase", "Erhöhen", "Augmenter"),
        (
            "Move step up",
            "Schritt nach oben verschieben",
            "Déplacer l’étape vers le haut",
        ),
        (
            "Move step down",
            "Schritt nach unten verschieben",
            "Déplacer l’étape vers le bas",
        ),
        // Info custom PGN tags and FEN opening search.
        (
            "Additional tags",
            "Zusätzliche Tags",
            "Balises supplémentaires",
        ),
        ("Tag name", "Tag-Name", "Nom de la balise"),
        ("Tag value", "Tag-Wert", "Valeur de la balise"),
        (
            "Tag name is required",
            "Tag-Name ist erforderlich",
            "Le nom de la balise est requis",
        ),
        (
            "Tag value is required",
            "Tag-Wert ist erforderlich",
            "La valeur de la balise est requise",
        ),
        (
            "Invalid tag name",
            "Ungültiger Tag-Name",
            "Nom de balise invalide",
        ),
        (
            "Tag already exists",
            "Tag existiert bereits",
            "La balise existe déjà",
        ),
        ("Remove tag", "Tag entfernen", "Supprimer la balise"),
        (
            "No matching openings",
            "Keine passenden Eröffnungen",
            "Aucune ouverture correspondante",
        ),
        ("Impossible check", "Unmögliches Schach", "Échec impossible"),
        ("Too much material", "Zu viel Material", "Trop de matériel"),
        // Setup editor controls.
        ("En passant", "En passant", "Prise en passant"),
        ("Halfmove clock", "Halbzug-Uhr", "Compteur de demi-coups"),
        ("Fullmove number", "Zugnummer", "Numéro de coup"),
        // Database games filter disclosure.
        ("More filters", "Mehr Filter", "Plus de filtres"),
        ("Hide filters", "Filter ausblenden", "Masquer les filtres"),
        ("Active filters", "Aktive Filter", "Filtres actifs"),
        (
            "Add database",
            "Datenbank hinzufügen",
            "Ajouter une base de données",
        ),
        (
            "Advanced tools and editing are disabled for databases opened outside the GPUI profile.",
            "Erweiterte Werkzeuge und Bearbeitung sind für Datenbanken deaktiviert, die außerhalb des GPUI-Profils geöffnet wurden.",
            "Les outils avancés et l'édition sont désactivés pour les bases de données ouvertes en dehors du profil GPUI.",
        ),
        (
            "Back to databases",
            "Zurück zu den Datenbanken",
            "Retour aux bases de données",
        ),
        (
            "Choose a name and location for the new database in the GPUI profile.",
            "Wähle einen Namen und einen Ort für die neue Datenbank im GPUI-Profil.",
            "Choisissez un nom et un emplacement pour la nouvelle base de données dans le profil GPUI.",
        ),
        (
            "Choose database file…",
            "Datenbankdatei auswählen…",
            "Choisir un fichier de base de données…",
        ),
        (
            "Choose database path…",
            "Datenbankpfad auswählen…",
            "Choisir le chemin de la base de données…",
        ),
        (
            "Clear selection",
            "Auswahl aufheben",
            "Effacer la sélection",
        ),
        (
            "Copy to database…",
            "In Datenbank kopieren…",
            "Copier vers une base de données…",
        ),
        (
            "Delete selected",
            "Ausgewählte löschen",
            "Supprimer la sélection",
        ),
        (
            "New databases are created in the GPUI profile's databases directory.",
            "Neue Datenbanken werden im Datenbankverzeichnis des GPUI-Profils erstellt.",
            "Les nouvelles bases de données sont créées dans le répertoire des bases de données du profil GPUI.",
        ),
        ("Next page", "Nächste Seite", "Page suivante"),
        (
            "No other databases available. Choose New database to create one.",
            "Keine weiteren Datenbanken verfügbar. Wähle Neue Datenbank, um eine zu erstellen.",
            "Aucune autre base de données disponible. Choisissez Nouvelle base de données pour en créer une.",
        ),
        (
            "Open an existing DuckDB or legacy .db3 database read-only. The file is not modified.",
            "Öffne eine vorhandene DuckDB- oder ältere .db3-Datenbank schreibgeschützt. Die Datei wird nicht verändert.",
            "Ouvrez une base de données DuckDB existante ou une ancienne base .db3 en lecture seule. Le fichier n'est pas modifié.",
        ),
        (
            "Opened files are remembered in the GPUI profile and can be converted from copies if they use the legacy format.",
            "Geöffnete Dateien werden im GPUI-Profil gemerkt und können aus Kopien konvertiert werden, wenn sie das ältere Format verwenden.",
            "Les fichiers ouverts sont mémorisés dans le profil GPUI et peuvent être convertis à partir de copies s'ils utilisent l'ancien format.",
        ),
        ("Position FEN", "FEN-Stellung", "Position FEN"),
        ("Previous page", "Vorherige Seite", "Page précédente"),
        (
            "Save changes",
            "Änderungen speichern",
            "Enregistrer les modifications",
        ),
        (
            "Select all matching",
            "Alle passenden auswählen",
            "Sélectionner toutes les correspondances",
        ),
        (
            "The source is copied first and never modified; the converted database is created in the GPUI profile.",
            "Die Quelldatei wird zuerst kopiert und nie verändert; die konvertierte Datenbank wird im GPUI-Profil erstellt.",
            "La source est d'abord copiée et n'est jamais modifiée ; la base de données convertie est créée dans le profil GPUI.",
        ),
        ("2D", "2D", "2D"),
        ("3D", "3D", "3D"),
        ("Change…", "Ändern…", "Modifier…"),
        ("Choose directory", "Ordner auswählen", "Choisir un dossier"),
        (
            "Decrease font size",
            "Schriftgröße verringern",
            "Réduire la taille de police",
        ),
        (
            "Decrease minimum games",
            "Mindestanzahl Partien verringern",
            "Réduire le nombre minimal de parties",
        ),
        (
            "Directory saved",
            "Ordner gespeichert",
            "Dossier enregistré",
        ),
        ("Import…", "Importieren…", "Importer…"),
        (
            "Increase font size",
            "Schriftgröße vergrößern",
            "Augmenter la taille de police",
        ),
        (
            "Increase minimum games",
            "Mindestanzahl Partien erhöhen",
            "Augmenter le nombre minimal de parties",
        ),
        (
            "sets omitted for licensing",
            "Sets aus Lizenzgründen ausgelassen",
            "ensembles omis pour des raisons de licence",
        ),
        (
            "Cancel download",
            "Download abbrechen",
            "Annuler le téléchargement",
        ),
        (
            "Cancel rename",
            "Umbenennen abbrechen",
            "Annuler le renommage",
        ),
        (
            "Choose PGN file…",
            "PGN-Datei auswählen…",
            "Choisir un fichier PGN…",
        ),
        (
            "Save player name",
            "Spielernamen speichern",
            "Enregistrer le nom du joueur",
        ),
        ("Sign out", "Abmelden", "Se déconnecter"),
        (
            "A file with that name already exists in the target folder.",
            "Im Zielordner existiert bereits eine Datei mit diesem Namen.",
            "Un fichier portant ce nom existe déjà dans le dossier cible.",
        ),
        ("Change folder…", "Ordner ändern…", "Changer de dossier…"),
        (
            "Existing files are never overwritten.",
            "Vorhandene Dateien werden nie überschrieben.",
            "Les fichiers existants ne sont jamais écrasés.",
        ),
        (
            "Export complete",
            "Export abgeschlossen",
            "Exportation terminée",
        ),
        ("File deleted", "Datei gelöscht", "Fichier supprimé"),
        ("File duplicated", "Datei dupliziert", "Fichier dupliqué"),
        (
            "Import applied",
            "Import angewendet",
            "Importation appliquée",
        ),
        ("Moved", "Verschoben", "Déplacé"),
        ("Open folder", "Ordner öffnen", "Ouvrir le dossier"),
        ("items skipped", "Einträge übersprungen", "éléments ignorés"),
        (
            "Confirm reset practice data",
            "Zurücksetzen der Übungsdaten bestätigen",
            "Confirmer la réinitialisation des données d'entraînement",
        ),
        ("Add engine", "Engine hinzufügen", "Ajouter un moteur"),
        (
            "Confirm remove engine",
            "Engine entfernen bestätigen",
            "Confirmer la suppression du moteur",
        ),
        (
            "Confirm delete",
            "Löschen bestätigen",
            "Confirmer la suppression",
        ),
        (
            "Create repertoire",
            "Repertoire erstellen",
            "Créer un répertoire",
        ),
        ("ELO", "Elo", "Elo"),
        ("Elo", "Elo", "Elo"),
        ("Elo 1 max", "Elo 1 max", "Elo 1 max"),
        ("Elo 1 min", "Elo 1 min", "Elo 1 min"),
        ("Elo 2 max", "Elo 2 max", "Elo 2 max"),
        ("Elo 2 min", "Elo 2 min", "Elo 2 min"),
        (
            "Go to position",
            "Zur Stellung springen",
            "Aller à la position",
        ),
        ("Rename player", "Spieler umbenennen", "Renommer le joueur"),
        ("Remove player", "Spieler entfernen", "Supprimer le joueur"),
        ("Add account", "Konto hinzufügen", "Ajouter un compte"),
        ("Import game", "Partie importieren", "Importer une partie"),
        ("Game URL", "Partie-URL", "URL de la partie"),
        (
            "Paste a PGN game here…",
            "Füge hier eine PGN-Partie ein…",
            "Collez une partie PGN ici…",
        ),
        (
            "Personal access token (optional)",
            "Persönliches Zugriffstoken (optional)",
            "Jeton d'accès personnel (facultatif)",
        ),
        ("Player name", "Spielername", "Nom du joueur"),
        ("Maximum ELO", "Maximales Elo", "Elo maximum"),
        ("Minimum ELO", "Minimales Elo", "Elo minimum"),
        (
            "Player 1 maximum ELO",
            "Maximales Elo Spieler 1",
            "Elo maximum joueur 1",
        ),
        (
            "Player 1 minimum ELO",
            "Minimales Elo Spieler 1",
            "Elo minimum joueur 1",
        ),
        (
            "Player 2 maximum ELO",
            "Maximales Elo Spieler 2",
            "Elo maximum joueur 2",
        ),
        (
            "Player 2 minimum ELO",
            "Minimales Elo Spieler 2",
            "Elo minimum joueur 2",
        ),
        (
            "Search databases",
            "Datenbanken durchsuchen",
            "Rechercher des bases de données",
        ),
        (
            "Search events",
            "Events durchsuchen",
            "Rechercher des événements",
        ),
        (
            "Search players",
            "Spieler durchsuchen",
            "Rechercher des joueurs",
        ),
        (
            "Tournament or event",
            "Turnier oder Veranstaltung",
            "Tournoi ou événement",
        ),
        ("From date", "Startdatum", "Date de début"),
        ("To date", "Enddatum", "Date de fin"),
        (
            "Type a sub-FEN pattern and press Enter",
            "Sub-FEN-Muster eingeben und Enter drücken",
            "Saisissez un motif sous-FEN et appuyez sur Entrée",
        ),
        (
            "e.g. O-O-O, Rac1 — press Enter to add",
            "z. B. O-O-O, Rac1 — Enter zum Hinzufügen",
            "p. ex. O-O-O, Rac1 — Entrée pour ajouter",
        ),
        (
            "e.g. e8=Q, O-O — press Enter to add",
            "z. B. e8=Q, O-O — Enter zum Hinzufügen",
            "p. ex. e8=Q, O-O — Entrée pour ajouter",
        ),
        ("Valid", "Gültig", "Valide"),
        ("Duplicates", "Duplikate", "Doublons"),
        ("Collapse", "Einklappen", "Réduire"),
        ("Expand", "Ausklappen", "Développer"),
        (
            "Explore database",
            "Datenbank erkunden",
            "Explorer la base de données",
        ),
        (
            "Database description",
            "Datenbankbeschreibung",
            "Description de la base de données",
        ),
        (
            "Database name",
            "Datenbankname",
            "Nom de la base de données",
        ),
        ("Black / White", "Schwarz / Weiß", "Noirs / Blancs"),
        ("White / Black", "Weiß / Schwarz", "Blancs / Noirs"),
        (
            "// Resolve duplicate rule types above",
            "// Doppelte Regeltypen oben auflösen",
            "// Résolvez les types de règles en double ci-dessus",
        ),
        (
            "// Empty query — add rules above",
            "// Leere Abfrage — füge oben Regeln hinzu",
            "// Requête vide — ajoutez des règles ci-dessus",
        ),
        ("Italian Game", "Italienische Eröffnung", "Partie italienne"),
        ("Ruy Lopez", "Spanische Eröffnung", "Ouverture espagnole"),
        ("Catalan", "Katalanisch", "Ouverture catalane"),
        (
            "French Defense",
            "Französische Verteidigung",
            "Défense française",
        ),
        ("King's Indian", "Königsindisch", "Défense est-indienne"),
        ("N/A", "k. A.", "N/D"),
        ("Cyan", "Türkis", "Cyan"),
        ("Grape", "Traube", "Raisin"),
        ("Green", "Grün", "Vert"),
        ("Indigo", "Indigo", "Indigo"),
        ("Lime", "Limette", "Lime"),
        ("Orange", "Orange", "Orange"),
        ("Pink", "Rosa", "Rose"),
        ("Red", "Rot", "Rouge"),
        ("Teal", "Blaugrün", "Bleu-vert"),
        ("Violet", "Violett", "Violet"),
        ("Yellow", "Gelb", "Jaune"),
        (
            "LAN (Large Algebraic Notation)",
            "LAN (erweiterte algebraische Notation)",
            "LAN (notation algébrique longue)",
        ),
        (
            "Manage saved local UCI engines and options",
            "Gespeicherte lokale UCI-Engines und Optionen verwalten",
            "Gérer les moteurs UCI locaux enregistrés et leurs options",
        ),
        (
            "Save preferences, shortcuts, recent file paths and custom folders for future migration.",
            "Einstellungen, Tastenkürzel, zuletzt geöffnete Dateipfade und benutzerdefinierte Ordner für eine spätere Migration speichern.",
            "Enregistrer les préférences, les raccourcis, les chemins des fichiers récents et les dossiers personnalisés pour une migration ultérieure.",
        ),
        (" (file missing)", " (Datei fehlt)", " (fichier manquant)"),
        ("ELO ?", "Elo ?", "Elo ?"),
        ("Engine ELO", "Engine-Elo", "Elo du moteur"),
        (
            "Engine buttons",
            "Engine-Schaltflächen",
            "Boutons du moteur",
        ),
        ("Engine name", "Engine-Name", "Nom du moteur"),
        ("Engine version", "Engine-Version", "Version du moteur"),
        (
            "Search engines",
            "Engines durchsuchen",
            "Rechercher des moteurs",
        ),
        (
            "Play: click or drag a piece, type a move (e2e4) and press Enter · Esc cancels",
            "Spielen: Figur anklicken oder ziehen, Zug eingeben (e2e4) und Enter drücken · Esc bricht ab",
            "Jouer : cliquez ou faites glisser une pièce, saisissez un coup (e2e4) et appuyez sur Entrée · Échap annule",
        ),
        (
            "Files: select a file, Enter opens it, Delete asks before deleting, type to search · Esc closes dialogs",
            "Dateien: Datei auswählen, Enter öffnet sie, Entf fragt vor dem Löschen nach, tippen zum Suchen · Esc schließt Dialoge",
            "Fichiers : sélectionnez un fichier, Entrée l'ouvre, Suppr demande avant suppression, tapez pour rechercher · Échap ferme les boîtes de dialogue",
        ),
        (
            "Add a comment...",
            "Kommentar hinzufügen…",
            "Ajouter un commentaire…",
        ),
        (
            "Comments can't contain }",
            "Kommentare dürfen kein } enthalten",
            "Les commentaires ne peuvent pas contenir de }",
        ),
        ("1 item", "1 Eintrag", "1 élément"),
        ("New name", "Neuer Name", "Nouveau nom"),
        ("{due} due", "{due} fällig", "{due} à faire"),
        (
            "shortcut must be 1..=64 printable characters",
            "Tastenkürzel muss aus 1 bis 64 druckbaren Zeichen bestehen",
            "Le raccourci doit comporter de 1 à 64 caractères imprimables",
        ),
        (
            "shortcut must contain printable ASCII without spaces",
            "Tastenkürzel darf nur druckbare ASCII-Zeichen ohne Leerzeichen enthalten",
            "Le raccourci ne doit contenir que des caractères ASCII imprimables sans espaces",
        ),
        (
            "unrecognized key combination",
            "Unbekannte Tastenkombination",
            "Combinaison de touches non reconnue",
        ),
        (
            "press a key together with any modifiers",
            "Drücke eine Taste zusammen mit den gewünschten Modifikatoren",
            "Appuyez sur une touche avec les modificateurs souhaités",
        ),
        (
            "that key cannot be saved as a shortcut",
            "Diese Taste kann nicht als Tastenkürzel gespeichert werden",
            "Cette touche ne peut pas être enregistrée comme raccourci",
        ),
        (
            "that key combination is too long",
            "Diese Tastenkombination ist zu lang",
            "Cette combinaison de touches est trop longue",
        ),
        (
            "Unknown shortcut action.",
            "Unbekannte Tastenkürzel-Aktion.",
            "Action de raccourci inconnue.",
        ),
        (
            "`{normalized}` is already assigned to {action}. Choose another combination.",
            "`{normalized}` ist bereits {action} zugewiesen. Wähle eine andere Kombination.",
            "`{normalized}` est déjà attribué à {action}. Choisissez une autre combinaison.",
        ),
        (
            "Default shortcut kept.",
            "Standard-Tastenkürzel beibehalten.",
            "Raccourci par défaut conservé.",
        ),
        (
            "Shortcut saved.",
            "Tastenkürzel gespeichert.",
            "Raccourci enregistré.",
        ),
        (
            "Shortcut reset to default.",
            "Tastenkürzel auf Standard zurückgesetzt.",
            "Raccourci réinitialisé par défaut.",
        ),
        (
            "Shortcut is already the default.",
            "Tastenkürzel ist bereits der Standard.",
            "Le raccourci est déjà celui par défaut.",
        ),
        (
            "All shortcuts reset to defaults.",
            "Alle Tastenkürzel auf Standard zurückgesetzt.",
            "Tous les raccourcis ont été réinitialisés par défaut.",
        ),
        (
            "Shortcuts are already at their defaults.",
            "Tastenkürzel sind bereits auf ihren Standardwerten.",
            "Les raccourcis sont déjà définis par défaut.",
        ),
        (
            "Saved shortcut `{}` conflicts with {}; using default.",
            "Gespeichertes Tastenkürzel `{}` steht im Konflikt mit {}; Standard wird verwendet.",
            "Le raccourci enregistré `{}` entre en conflit avec {} ; le raccourci par défaut est utilisé.",
        ),
        (
            "Saved shortcut `{}` is invalid ({error}); using default.",
            "Gespeichertes Tastenkürzel `{}` ist ungültig ({error}); Standard wird verwendet.",
            "Le raccourci enregistré `{}` n’est pas valide ({error}) ; le raccourci par défaut est utilisé.",
        ),
        (
            "Default shortcut `{binding}` conflicts with {owner_label}; skipped.",
            "Standard-Tastenkürzel `{binding}` steht im Konflikt mit {owner_label}; übersprungen.",
            "Le raccourci par défaut `{binding}` entre en conflit avec {owner_label} ; ignoré.",
        ),
        ("Edit PGN", "PGN bearbeiten", "Éditer le PGN"),
        (
            "Play: click or drag a piece · Esc cancels",
            "Spielen: Figur anklicken oder ziehen · Esc bricht ab",
            "Jouer : cliquez ou faites glisser une pièce · Échap annule",
        ),
        (
            "Tab for comments · Ctrl/Cmd+S saves to the file · Save As creates a copy",
            "Tab für Kommentare · Strg/Cmd+S speichert in die Datei · Speichern unter erstellt eine Kopie",
            "Tab pour les commentaires · Ctrl/Cmd+S enregistre dans le fichier · Enregistrer sous crée une copie",
        ),
        (
            "forked from {name} by {author}",
            "Basiert auf {name} von {author}",
            "Basé sur {name} de {author}",
        ),
        ("Type", "Typ", "Type"),
        (
            "Edit the current position · Apply replaces the game · Esc cancels",
            "Aktuelle Stellung bearbeiten · Übernehmen ersetzt die Partie · Esc bricht ab",
            "Modifier la position actuelle · Appliquer remplace la partie · Échap annule",
        ),
        // Round 10 first-run welcome and Help import action.
        (
            "Welcome to En Croissant",
            "Willkommen bei En Croissant",
            "Bienvenue dans En Croissant",
        ),
        (
            "This app keeps its own profile. Bring your data from En Croissant, or start fresh.",
            "Diese App verwendet ein eigenes Profil. Übernimm deine Daten aus En Croissant oder starte neu.",
            "Cette application utilise son propre profil. Importez vos données depuis En Croissant ou repartez de zéro.",
        ),
        (
            "Existing En Croissant data found at {path}",
            "Vorhandene En-Croissant-Daten gefunden unter {path}",
            "Données En Croissant existantes trouvées dans {path}",
        ),
        (
            "No existing En Croissant data found at the default location.",
            "Keine vorhandenen En-Croissant-Daten am Standardspeicherort gefunden.",
            "Aucune donnée En Croissant existante trouvée à l’emplacement par défaut.",
        ),
        (
            "For open tabs and unsaved trees, export a migration JSON from En Croissant (Tauri).",
            "Für offene Tabs und ungespeicherte Zugbäume exportiere eine Migrations-JSON aus En Croissant (Tauri).",
            "Pour les onglets ouverts et les arbres non enregistrés, exportez un JSON de migration depuis En Croissant (Tauri).",
        ),
        (
            "Import from En Croissant…",
            "Aus En Croissant importieren…",
            "Importer depuis En Croissant…",
        ),
        (
            "Choose a Tauri folder or export JSON, then apply.",
            "Tauri-Ordner oder Export-JSON wählen, dann anwenden.",
            "Choisissez un dossier Tauri ou un JSON d’export, puis appliquez.",
        ),
        ("Start fresh", "Neu beginnen", "Commencer à zéro"),
        (
            "Use a clean profile. Import later from Settings.",
            "Sauberes Profil starten. Import später in den Einstellungen möglich.",
            "Utiliser un profil vierge. Import ultérieur depuis les paramètres.",
        ),
        (
            "Preview what will be imported, then apply. The Tauri profile is only read, never modified.",
            "Vorschau der zu importierenden Daten anzeigen und dann anwenden. Das Tauri-Profil wird nur gelesen, nie verändert.",
            "Prévisualisez ce qui sera importé, puis appliquez. Le profil Tauri est uniquement lu, jamais modifié.",
        ),
        ("Back", "Zurück", "Retour"),
        (
            "3D mode is unavailable: the bundled 3D board and piece assets have an unclear redistribution licence.",
            "Der 3D-Modus ist nicht verfügbar: Die Weiterverbreitungslizenz der mitgelieferten 3D-Brett- und Figuren-Assets ist unklar.",
            "Le mode 3D n’est pas disponible : la licence de redistribution des ressources 3D de plateau et de pièces fournies n’est pas claire.",
        ),
        // Stable channel (Tempozug) identity strings decided 2026-12-20.
        (
            "Welcome to Tempozug",
            "Willkommen bei Tempozug",
            "Bienvenue dans Tempozug",
        ),
        ("About Tempozug", "Über Tempozug", "À propos de Tempozug"),
        ("Hide Tempozug", "Tempozug ausblenden", "Masquer Tempozug"),
        ("Quit Tempozug", "Tempozug beenden", "Quitter Tempozug"),
        (
            "Help improve Tempozug by sending anonymous usage data",
            "Hilf mit, Tempozug durch anonyme Nutzungsdaten zu verbessern",
            "Aidez à améliorer Tempozug en envoyant des données d’utilisation anonymes",
        ),
        (
            "{path} was modified outside Tempozug. Overwrite it with your changes?",
            "{path} wurde außerhalb von Tempozug geändert. Mit deinen Änderungen überschreiben?",
            "{path} a été modifié en dehors de Tempozug. L’écraser avec vos modifications ?",
        ),
        (
            "Are you sure you want to remove this engine from Tempozug?",
            "Möchtest du diese Engine wirklich aus Tempozug entfernen?",
            "Voulez-vous vraiment retirer ce moteur de Tempozug ?",
        ),
        (
            "This database uses an older Tempozug format. Convert it to use it in this version. A new database will be created and the original file will be kept.",
            "Diese Datenbank verwendet ein älteres Tempozug-Format. Konvertiere sie, um sie in dieser Version zu verwenden. Eine neue Datenbank wird erstellt und die Originaldatei bleibt erhalten.",
            "Cette base de données utilise un ancien format Tempozug. Convertissez-la pour l’utiliser dans cette version. Une nouvelle base de données sera créée et le fichier d’origine sera conservé.",
        ),
        (
            "Expected an SVG with Tempozug position metadata.",
            "Ein SVG mit Tempozug-Stellungsmetadaten erwartet.",
            "SVG avec métadonnées de position Tempozug attendu.",
        ),
        (
            "No stable release has been published yet",
            "Es wurde noch keine stabile Version veröffentlicht",
            "Aucune version stable n’a encore été publiée",
        ),
        (
            "Based on {name} by {author}",
            "Basiert auf {name} von {author}",
            "Basé sur {name} par {author}",
        ),
    ]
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
        "Type a move (e2e4) and press Enter · Tab for comments · Ctrl/Cmd+S saves to the file · Save As creates a copy",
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
        "No evaluations yet — generate a report or add [%eval ...] PGN comments.",
    ),
    ("report.start", "Start"),
    ("report.no_value", "—"),
    ("report.generate", "Generate report"),
    ("report.generating", "Generating report"),
    ("report.generated", "Report generated"),
    ("report.cancelling", "Cancelling…"),
    ("report.cancelled", "Report cancelled."),
    ("report.positions", "{done} of {total} positions"),
    ("report.engine_required", "Engine is required"),
    ("report.invalid_value", "Value must be a positive number"),
    ("report.reversed", "Reversed analysis"),
    (
        "report.reversed_desc",
        "Analyze the game starting from the last move.",
    ),
    ("report.annotate_novelties", "Annotate Novelties"),
    (
        "report.annotate_novelties_desc",
        "Add a comment to the first position that is not in the reference database.",
    ),
    ("report.show_variations", "Show variations"),
    (
        "report.show_variations_desc",
        "Add best continuation lines for mistakes.",
    ),
    (
        "report.ref_db_required",
        "No reference database selected. Select one first in the databases page",
    ),
    ("report.engine_error", "Engine error"),
    ("report.engine_disconnected", "Engine disconnected"),
    ("report.engine_timeout", "Engine handshake timed out"),
    ("report.failed", "Report failed"),
    ("report.analysis_cancelled", "Analysis cancelled"),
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
    // Databases page.
    (
        "databases.the_aix_extension_could_not_be_loaded_on_this_pl",
        "The AIX extension could not be loaded on this platform.",
    ),
    (
        "databases.aixchess_duckdb_extension_was_not_found_next_to_",
        "aixchess.duckdb_extension was not found next to the application resources.",
    ),
    ("databases.any_result", "Any result"),
    (
        "databases.use_dates_in_yyyy_mm_dd_format",
        "Use dates in YYYY-MM-DD format.",
    ),
    ("databases.invalid_elo_range", "Invalid ELO range"),
    ("databases.operation_cancelled", "Operation cancelled"),
    (
        "databases.position_search_needs_the_aix_extension_which_is",
        "Position search needs the AIX extension, which is not available on this platform.",
    ),
    ("databases.unknown", "Unknown"),
    ("databases.database_storage_error", "Database storage error"),
    (
        "databases.database_settings_invalid",
        "Database settings invalid",
    ),
    ("databases.select_pgn_files", "Select PGN files"),
    ("databases.open_database_file", "Open database file"),
    (
        "databases.select_a_duckdb_or_db3_database_file",
        "Select a .duckdb or .db3 database file.",
    ),
    ("databases.name_is_required", "Name is required"),
    ("databases.path_is_required", "Path is required"),
    ("databases.name_already_used", "Name already used"),
    ("databases.database_error", "Database error"),
    ("databases.imported_games", "Imported games:"),
    ("databases.database_converted", "Database converted"),
    ("databases.added_games", "Added games:"),
    ("databases.import_cancelled", "Import cancelled."),
    (
        "databases.this_database_was_opened_read_only_outside_the_g",
        "This database was opened read-only outside the GPUI profile.",
    ),
    ("databases.database_info_saved", "Database info saved"),
    (
        "databases.close_games_opened_from_this_database_before_com",
        "Close games opened from this database before compacting it.",
    ),
    ("databases.database_compacted", "Database compacted"),
    (
        "databases.duplicate_games_removed",
        "Duplicate games removed",
    ),
    ("databases.empty_games_removed", "Empty games removed"),
    (
        "databases.enter_two_different_player_names",
        "Enter two different player names.",
    ),
    ("databases.players_merged", "Players merged"),
    ("databases.database_deleted", "Database deleted"),
    ("databases.export_failed", "Export failed"),
    (
        "databases.choose_a_new_output_file_existing_files_are_not_",
        "Choose a new output file; existing files are not overwritten.",
    ),
    ("databases.exported_to", "Exported to"),
    ("databases.no_database_selected", "No database selected"),
    (
        "databases.the_start_date_must_be_before_the_end_date",
        "The start date must be before the end date.",
    ),
    ("databases.could_not_load_game", "Could not load game"),
    (
        "databases.this_database_was_opened_read_only_use_save_as_t",
        "This database was opened read-only. Use Save As to export a copy.",
    ),
    ("databases.saving_to_database", "Saving to database…"),
    ("databases.saved_to_database", "Saved to database"),
    ("databases.exported_games", "Exported games:"),
    ("databases.to", "to"),
    ("databases.deleted_games", "Deleted games:"),
    ("databases.from", "from"),
    (
        "databases.the_new_database_already_exists_choose_another_n",
        "The new database already exists. Choose another name.",
    ),
    ("databases.copied_games", "Copied games:"),
    ("databases.game_deleted", "Game deleted"),
    ("databases.databases", "Databases"),
    ("databases.games", "games"),
    ("databases.working", "Working…"),
    ("databases.importing", "Importing:"),
    ("databases.loading_databases", "Loading databases…"),
    ("databases.no_results", "No results"),
    ("databases.no_databases_installed", "No databases installed"),
    (
        "databases.add_a_database_to_get_started",
        "Add a database to get started",
    ),
    (
        "databases.check_if_the_file_exists_and_that_it_is_not_corr",
        "Check if the file exists and that it is not corrupted.",
    ),
    ("databases.reference_database", "Reference database"),
    ("databases.conversion_required", "Conversion required"),
    ("databases.reference", "Reference"),
    ("databases.read_only", "Read-only"),
    (
        "databases.there_was_an_error_loading_this_database",
        "There was an error loading this database",
    ),
    ("databases.reason", "Reason"),
    (
        "databases.this_database_uses_an_older_en_croissant_format_",
        "This database uses an older En Croissant format. Convert it to use it in this version. A new database will be created and the original file will be kept.",
    ),
    ("databases.name", "Name"),
    ("databases.description", "Description"),
    ("databases.read_only_1", "Read-only:"),
    (
        "databases.opened_outside_the_gpui_profile_writing_to_share",
        "opened outside the GPUI profile. Writing to shared libraries is disabled until the migration gate.",
    ),
    ("databases.merge_players", "Merge Players"),
    ("databases.batch_delete", "Batch Delete"),
    ("databases.compact_database", "Compact database"),
    (
        "databases.compact_the_database_to_save_disk_space",
        "Compact the database to save disk space.",
    ),
    ("databases.add_database", "Add Database"),
    ("databases.import_pgn", "Import PGN"),
    ("databases.open_database", "Open database"),
    (
        "databases.click_to_select_the_pgn_file",
        "Click to select the PGN file",
    ),
    ("databases.pgn_file", "PGN file"),
    ("databases.delete_database", "Delete Database"),
    (
        "databases.are_you_sure_you_want_to_delete_this_database",
        "Are you sure you want to delete this database?",
    ),
    ("databases.players", "players"),
    ("databases.events", "events"),
    ("databases.delete_games", "Delete games"),
    ("databases.copy_games", "Copy games"),
    ("databases.delete_exactly", "Delete exactly"),
    ("databases.games_from", "games from"),
    ("databases.this_cannot_be_undone", "This cannot be undone."),
    ("databases.choose_where_to_copy", "Choose where to copy"),
    ("databases.selected_games", "selected games."),
    ("databases.existing_database", "Existing database"),
    ("databases.new_database", "New database"),
    ("databases.delete_game", "Delete game"),
    (
        "databases.delete_exactly_1_game_from",
        "Delete exactly 1 game from",
    ),
    ("databases.sides", "Sides"),
    ("databases.result", "Result"),
    ("databases.loading", "Loading…"),
    ("databases.selected", "selected"),
    ("databases.site", "Site"),
    ("databases.no_games_found", "No games found"),
    ("databases.page", "Page"),
    ("databases.no_players_found", "No players found"),
    ("databases.no_tournaments_found", "No tournaments found"),
    ("databases.no_game_selected", "No game selected"),
    ("databases.no_player_selected", "No player selected"),
    (
        "databases.processing_player_data",
        "Processing player data...",
    ),
    ("databases.peak", "Peak"),
    ("databases.no_tournament_selected", "No tournament selected"),
    ("databases.games_1", "Games"),
    ("databases.leaderboard", "Leaderboard"),
    ("databases.players_1", "Players"),
    ("databases.local", "Local"),
    (
        "databases.no_reference_database_selected",
        "No reference database selected.",
    ),
    (
        "databases.add_a_database_and_mark_it_as_the_reference",
        "Add a database and mark it as the reference.",
    ),
    ("databases.stats", "Stats"),
    ("databases.matches", "matches"),
    ("databases.searching", "Searching…"),
    ("databases.move", "Move"),
    ("databases.results", "Results"),
    ("databases.game_end", "Game end"),
    ("databases.total", "Total"),
    ("databases.select_game", "Select game"),
    ("databases.unrated", "Unrated"),
    ("databases.analyze_game", "Analyze game"),
    ("databases.database", "Database"),
    ("databases.editable", "editable"),
    ("databases.read_only_2", "read-only"),
    ("databases.save_to_database", "Save to database"),
    (
        "databases.databases_select_a_database_double_click_or_ente",
        "Databases: select a database, double-click or Enter opens it · Esc closes dialogs",
    ),
    (
        "databases.database_select_rows_with_the_arrow_keys_enter_o",
        "Database: select rows with the arrow keys · Enter or double-click opens a game · Esc returns to Databases",
    ),
    // Board accessibility.
    ("play.square", "Square"),
    ("ui.extra_0", "Account added"),
    ("ui.extra_1", "Account not found"),
    ("ui.extra_2", "Accounts"),
    ("ui.extra_3", "Activity"),
    ("ui.extra_4", "Add"),
    ("ui.extra_5", "Add Engine"),
    ("ui.extra_6", "Add New"),
    ("ui.extra_7", "Add an engine to get started"),
    ("ui.extra_8", "All"),
    ("ui.extra_9", "Allows faster game downloads"),
    (
        "ui.extra_10",
        "Are you sure you want to remove this engine from En Croissant?",
    ),
    ("ui.extra_11", "Author"),
    ("ui.extra_12", "Binary file"),
    ("ui.extra_13", "Blitz"),
    ("ui.extra_14", "Bullet"),
    ("ui.extra_15", "Cancel sign-in"),
    ("ui.extra_16", "Cancelling…"),
    ("ui.extra_17", "Change"),
    ("ui.extra_18", "Chess.com"),
    ("ui.extra_19", "Choose binary…"),
    ("ui.extra_20", "Classical"),
    ("ui.extra_21", "Click to select the binary file"),
    ("ui.extra_22", "Copy JSON"),
    ("ui.extra_23", "Correspondence"),
    ("ui.extra_24", "Credential store unavailable"),
    (
        "ui.keychain_unavailable",
        "The system keychain is unavailable, so Lichess sign-in can't be saved. On Linux, install and unlock a Secret Service keyring such as GNOME Keyring or KWallet.",
    ),
    ("ui.extra_25", "Daily"),
    ("ui.extra_26", "Detect options"),
    ("ui.extra_27", "Detected"),
    ("ui.extra_28", "Detecting UCI options…"),
    ("ui.extra_29", "Detecting…"),
    ("ui.extra_30", "Download cancelled"),
    ("ui.extra_31", "Downloaded PGN file was not found."),
    ("ui.extra_32", "Downloading games…"),
    ("ui.extra_33", "Draws"),
    ("ui.extra_34", "Duplicate"),
    ("ui.extra_35", "Edit JSON"),
    ("ui.extra_36", "Engine configuration copied."),
    ("ui.extra_37", "Engine option completed."),
    ("ui.extra_38", "Engines"),
    ("ui.extra_39", "Enter a game URL"),
    ("ui.extra_40", "Enter a username or access token"),
    ("ui.extra_41", "Failed to fetch games."),
    ("ui.extra_42", "From file"),
    ("ui.extra_43", "Game URL (lichess or chess.com)"),
    ("ui.extra_44", "Games downloaded"),
    ("ui.extra_45", "Games per month"),
    (
        "ui.extra_46",
        "Group multiple accounts belonging to one player",
    ),
    ("ui.extra_47", "Highest"),
    ("ui.extra_48", "Import"),
    ("ui.extra_49", "Importing games…"),
    ("ui.extra_50", "Importing…"),
    ("ui.extra_51", "Invalid PGN"),
    ("ui.extra_52", "Latest"),
    ("ui.extra_53", "Lichess"),
    ("ui.extra_54", "Loading games…"),
    ("ui.extra_55", "Login with browser"),
    ("ui.extra_56", "Losses"),
    ("ui.extra_57", "Manage engines"),
    (
        "ui.extra_58",
        "Move: {input} · Enter to play · Esc to cancel",
    ),
    ("ui.extra_59", "No accounts connected"),
    ("ui.extra_60", "No binary selected"),
    ("ui.extra_61", "No configurable UCI options."),
    ("ui.extra_62", "No engine selected"),
    ("ui.extra_63", "No games for this time control."),
    ("ui.extra_64", "No games with ratings in this period."),
    ("ui.extra_65", "No ratings available"),
    ("ui.extra_66", "Number of lines"),
    ("ui.extra_67", "OR"),
    ("ui.extra_68", "Open Engines"),
    ("ui.extra_69", "Open PGN file…"),
    ("ui.extra_70", "Overview"),
    ("ui.extra_71", "Personal access token"),
    ("ui.extra_72", "Player Name"),
    ("ui.extra_73", "Principal variations requested per search"),
    ("ui.extra_74", "Profile directory is unavailable."),
    ("ui.extra_75", "Public account"),
    ("ui.extra_76", "Rapid"),
    ("ui.extra_77", "Rating history"),
    ("ui.extra_78", "Ratings"),
    ("ui.extra_79", "Ratings from games · {count} dates"),
    ("ui.extra_80", "Reading engine options"),
    ("ui.extra_81", "Remove Engine"),
    ("ui.extra_82", "Remove engine"),
    ("ui.extra_83", "Reset to default"),
    ("ui.extra_84", "Run engine option"),
    ("ui.extra_85", "Running engine option"),
    ("ui.extra_86", "Save"),
    ("ui.extra_87", "Search"),
    ("ui.extra_88", "Select Syzygy tablebase folders"),
    ("ui.extra_89", "Select engine binary"),
    ("ui.extra_90", "Select file"),
    ("ui.extra_91", "Settings are not saved"),
    ("ui.extra_92", "Sign-in cancelled"),
    ("ui.extra_93", "Signed out"),
    ("ui.extra_94", "Signing in…"),
    ("ui.extra_95", "Stored in the system credential store"),
    ("ui.extra_96", "The stored credential could not be removed."),
    ("ui.extra_97", "This action cannot be undone."),
    ("ui.extra_98", "Time control"),
    ("ui.extra_99", "UCI options have not been detected yet."),
    ("ui.extra_100", "UCI options updated."),
    ("ui.extra_101", "UltraBullet"),
    ("ui.extra_102", "Unnamed engine"),
    ("ui.extra_103", "Username"),
    ("ui.extra_104", "Username is required"),
    ("ui.extra_105", "Version"),
    ("ui.extra_106", "View and change keyboard shortcuts"),
    ("ui.extra_107", "Website"),
    ("ui.extra_108", "Wins"),
    ("ui.extra_109", "accounts-add"),
    ("ui.extra_110", "authenticated"),
    ("ui.extra_111", "connected"),
    ("ui.extra_112", "fixed"),
    ("ui.extra_113", "last update: {date}"),
    ("ui.extra_114", "options"),
    ("ui.extra_115", "saved"),
    ("ui.extra_116", "Choose engine…"),
    ("ui.extra_117", "Choose UCI engine…"),
    ("ui.extra_118", "Add an engine to get started"),
    (
        "ui.extra_119",
        "Engines: add a local UCI engine, edit its options, or remove it · Esc closes dialogs",
    ),
    (
        "ui.extra_120",
        "Accounts: add a Lichess or Chess.com account, download games or import a game URL · Esc closes dialogs",
    ),
    ("ui.extra_121", "Default PV lines"),
    ("gpui_sound", "Sound"),
    (
        "gpui_sound_desc",
        "Choose the move sound collection and volume",
    ),
    ("gpui_sound_collection", "Sound collection"),
    (
        "gpui_sound_collection_desc",
        "Move sound pack used on boards",
    ),
    ("gpui_volume", "Volume"),
    ("gpui_volume_desc", "Move sound volume with preview"),
    ("gpui_futuristic", "Futuristic"),
    ("gpui_lisp", "Lisp"),
    ("gpui_nes", "NES"),
    ("gpui_piano", "Piano"),
    ("gpui_robot", "Robot"),
    ("gpui_sfx", "SFX"),
    ("gpui_woodland", "WoodLand"),
    ("gpui_import", "Import"),
    ("gpui_import_title", "Import from En Croissant (Tauri)"),
    (
        "gpui_import_desc",
        "Bring preferences, tabs, engines and practice decks from the Tauri app",
    ),
    (
        "gpui_import_intro",
        "Import preferences, tabs, engines and practice decks from an En Croissant (Tauri) export. The Tauri profile is only read, never modified.",
    ),
    (
        "gpui_import_path_placeholder",
        "Snapshot JSON or Tauri folder path",
    ),
    ("gpui_import_source_aria", "Migration source path"),
    ("gpui_load_path", "Load path"),
    ("gpui_choose_export", "Choose export file…"),
    ("gpui_choose_tauri_folder", "Choose Tauri folder…"),
    ("gpui_choose_export_prompt", "Choose export JSON"),
    ("gpui_choose_tauri_prompt", "Choose Tauri app-data folder"),
    (
        "gpui_enter_path",
        "Enter a path to an export file or Tauri folder",
    ),
    ("gpui_could_not_read", "Could not read migration source"),
    ("gpui_import_failed", "Import failed"),
    ("gpui_profile_unavailable", "Profile directory unavailable"),
    ("gpui_migration_failed", "Migration failed"),
    ("gpui_nothing_listed", "Nothing listed"),
    ("gpui_not_yet_supported", "Not yet supported"),
    ("gpui_obsolete", "Obsolete"),
    ("gpui_imported", "Imported"),
    ("gpui_skipped", "Skipped"),
    ("gpui_unsupported", "Unsupported"),
    ("gpui_notation", "Notation"),
    ("gpui_shortcuts", "Shortcuts"),
    ("gpui_tabs", "Tabs"),
    ("gpui_practice_decks", "Practice decks"),
    ("gpui_apply_import", "Apply import"),
    ("gpui_import_complete", "Import complete"),
    ("gpui_no_preview", "No import preview yet"),
    (
        "gpui_no_preview_desc",
        "Choose an export file or Tauri folder above to preview the import.",
    ),
    (
        "gpui_retry_hint",
        "Retry skipped re-reads the same source after fixing missing paths or directories.",
    ),
    ("gpui_retry_skipped", "Retry skipped"),
    ("gpui_importing_game", "Importing game…"),
    ("gpui_imported_link", "Imported game link."),
    ("gpui_files_title", "Files"),
    ("gpui_files_no_selection", "No file selected"),
    ("gpui_files_no_games", "No games in this file"),
    ("gpui_files_no_moves", "No moves"),
    ("gpui_files_file_type", "File type"),
    ("gpui_files_game", "Game"),
    ("gpui_files_repertoire", "Repertoire"),
    ("gpui_files_tournament", "Tournament"),
    ("gpui_files_puzzle", "Puzzle"),
    ("gpui_files_other", "Other"),
    (
        "gpui_files_delete_question",
        "Are you sure you want to delete {fileName}?",
    ),
    ("gpui_files_delete_search", "Choose document directory"),
    (
        "gpui_files_empty_hint",
        "Create a file or folder to get started",
    ),
    ("gpui_files_open_folder_failed", "Open folder failed"),
    (
        "gpui_files_delete_file_warning",
        "This permanently deletes the PGN and its .info metadata. This cannot be undone.",
    ),
    (
        "gpui_files_delete_dir_warning",
        "This permanently deletes the folder and all its contents. This cannot be undone.",
    ),
    ("gpui_files_items", "{count} items"),
    ("gpui_files_game_one", "1 game"),
    ("gpui_files_game_many", "{count} games"),
    ("gpui_files_exists", "File already exists"),
    ("gpui_files_not_found", "File not found"),
    ("gpui_files_invalid_name", "Invalid file name"),
    ("gpui_files_not_regular", "Not a regular file"),
    ("gpui_practice_again", "Again"),
    ("gpui_practice_hard", "Hard"),
    ("gpui_practice_good", "Good"),
    ("gpui_practice_easy", "Easy"),
    ("gpui_practice_due", "Due"),
    ("gpui_practice_practiced", "Practiced"),
    ("gpui_practice_unseen", "Unseen"),
    ("gpui_practice_correct", "Correct"),
    ("gpui_practice_progress", "Progress"),
    ("gpui_practice_deck_synced", "Deck synced"),
    ("gpui_practice_sync_added", "{{number}} new positions added"),
    ("gpui_practice_sync_removed", "{{number}} positions removed"),
    ("gpui_practice_reset_title", "Reset opening data"),
    (
        "gpui_practice_reset_desc",
        "Are you sure you want to reset the opening data for \"{name}\"? All the learning progress will be lost.",
    ),
    ("gpui_practice_how_difficult", "How difficult was this?"),
    ("gpui_practice_keyboard_hint", "Press 1-4 to rate quickly"),
    ("gpui_practice_make_move", "Make your move on the board..."),
    ("gpui_practice_correct_move", "The correct move was {move}"),
    (
        "gpui_practice_practiced_all",
        "You have practiced all positions.",
    ),
    ("gpui_practice_next_review", "The next review is on"),
    (
        "gpui_practice_no_positions",
        "There are no positions to practice. Use the Build tab to add moves to your repertoire.",
    ),
    (
        "gpui_practice_off_position",
        "You've navigated away from the practice position.",
    ),
    (
        "gpui_practice_no_positions_yet",
        "You haven't added any positions to practice yet.",
    ),
    ("gpui_practice_no_logs", "No logs yet"),
    ("gpui_practice_settings", "Practice settings"),
    ("gpui_practice_auto_difficulty", "Auto-select Difficulty"),
    ("gpui_practice_repertoire_depth", "Repertoire Depth"),
    (
        "gpui_practice_repertoire_depth_desc",
        "Minimum number of games for a move to be considered relevant",
    ),
    ("gpui_practice_side", "Practice side:"),
    ("gpui_practice_total_moves", "Total moves"),
    ("gpui_practice_leaf_nodes", "Leaf nodes"),
    ("gpui_practice_max_depth", "Max depth"),
    ("gpui_practice_start_path", "Start move path:"),
    (
        "gpui_practice_build_hint",
        "Play some moves and mark as Start when you reach the starting position of the desired opening.",
    ),
    (
        "gpui_practice_no_ref_db",
        "Select a reference database to use the Build view.",
    ),
    ("gpui_practice_ref_db", "Reference database selected"),
    ("gpui_practice_position_moves", "Moves at this position"),
    (
        "gpui_practice_no_moves",
        "No moves found in the reference database for this position.",
    ),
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
        "Zug eingeben (e2e4) und Enter drücken · Tab für Kommentare · Strg/Cmd+S speichert in die Datei · Speichern unter erstellt eine Kopie",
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
        "Noch keine Bewertungen — erstelle einen Bericht oder füge [%eval ...]-PGN-Kommentare hinzu.",
    ),
    ("report.start", "Start"),
    ("report.no_value", "—"),
    ("report.generate", "Bericht erstellen"),
    ("report.generating", "Bericht wird erstellt"),
    ("report.generated", "Bericht erstellt"),
    ("report.cancelling", "Wird abgebrochen…"),
    ("report.cancelled", "Bericht abgebrochen."),
    ("report.positions", "{done} von {total} Stellungen"),
    ("report.engine_required", "Engine ist erforderlich"),
    (
        "report.invalid_value",
        "Der Wert muss eine positive Zahl sein",
    ),
    ("report.reversed", "Umgekehrte Analyse"),
    (
        "report.reversed_desc",
        "Analysiere die Partie beginnend mit dem letzten Zug.",
    ),
    ("report.annotate_novelties", "Neuheiten annotieren"),
    (
        "report.annotate_novelties_desc",
        "Füge einen Kommentar zur ersten Stellung hinzu, die nicht in der Referenzdatenbank enthalten ist.",
    ),
    ("report.show_variations", "Varianten anzeigen"),
    (
        "report.show_variations_desc",
        "Füge beste Fortsetzungslinien für Fehler hinzu.",
    ),
    (
        "report.ref_db_required",
        "Keine Referenzdatenbank ausgewählt. Wähle zuerst eine auf der Datenbankseite aus",
    ),
    ("report.engine_error", "Engine-Fehler"),
    ("report.engine_disconnected", "Engine getrennt"),
    (
        "report.engine_timeout",
        "UCI-Handshake hat das Zeitlimit überschritten",
    ),
    ("report.failed", "Bericht fehlgeschlagen"),
    ("report.analysis_cancelled", "Analyse abgebrochen"),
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
    // Databases page.
    (
        "databases.the_aix_extension_could_not_be_loaded_on_this_pl",
        "Die AIX-Erweiterung konnte auf dieser Plattform nicht geladen werden.",
    ),
    (
        "databases.aixchess_duckdb_extension_was_not_found_next_to_",
        "aixchess.duckdb_extension wurde nicht neben den Anwendungsressourcen gefunden.",
    ),
    ("databases.any_result", "Beliebiges Ergebnis"),
    (
        "databases.use_dates_in_yyyy_mm_dd_format",
        "Verwende Datumsangaben im Format JJJJ-MM-TT.",
    ),
    ("databases.invalid_elo_range", "Ungültiger ELO-Bereich"),
    ("databases.operation_cancelled", "Vorgang abgebrochen"),
    (
        "databases.position_search_needs_the_aix_extension_which_is",
        "Die Stellungssuche benötigt die AIX-Erweiterung, die auf dieser Plattform nicht verfügbar ist.",
    ),
    ("databases.unknown", "Unbekannt"),
    (
        "databases.database_storage_error",
        "Datenbankspeicherfehler",
    ),
    (
        "databases.database_settings_invalid",
        "Datenbankeinstellungen ungültig",
    ),
    ("databases.select_pgn_files", "PGN-Dateien auswählen"),
    ("databases.open_database_file", "Datenbankdatei öffnen"),
    (
        "databases.select_a_duckdb_or_db3_database_file",
        "Wähle eine .duckdb- oder .db3-Datenbankdatei.",
    ),
    ("databases.name_is_required", "Name ist erforderlich"),
    ("databases.path_is_required", "Pfad ist erforderlich"),
    ("databases.name_already_used", "Name bereits verwendet"),
    ("databases.database_error", "Datenbankfehler"),
    ("databases.imported_games", "Importierte Partien:"),
    ("databases.database_converted", "Datenbank konvertiert"),
    ("databases.added_games", "Hinzugefügte Partien:"),
    ("databases.import_cancelled", "Import abgebrochen."),
    (
        "databases.this_database_was_opened_read_only_outside_the_g",
        "Diese Datenbank wurde schreibgeschützt außerhalb des GPUI-Profils geöffnet.",
    ),
    (
        "databases.database_info_saved",
        "Datenbankinformationen gespeichert",
    ),
    (
        "databases.close_games_opened_from_this_database_before_com",
        "Schließe Partien aus dieser Datenbank, bevor du sie komprimierst.",
    ),
    ("databases.database_compacted", "Datenbank komprimiert"),
    (
        "databases.duplicate_games_removed",
        "Doppelte Partien entfernt",
    ),
    ("databases.empty_games_removed", "Leere Partien entfernt"),
    (
        "databases.enter_two_different_player_names",
        "Gib zwei verschiedene Spielernamen ein.",
    ),
    ("databases.players_merged", "Spieler zusammengeführt"),
    ("databases.database_deleted", "Datenbank gelöscht"),
    ("databases.export_failed", "Export fehlgeschlagen"),
    (
        "databases.choose_a_new_output_file_existing_files_are_not_",
        "Wähle eine neue Ausgabedatei; vorhandene Dateien werden nicht überschrieben.",
    ),
    ("databases.exported_to", "Exportiert nach"),
    (
        "databases.no_database_selected",
        "Keine Datenbank ausgewählt",
    ),
    (
        "databases.the_start_date_must_be_before_the_end_date",
        "Das Startdatum muss vor dem Enddatum liegen.",
    ),
    (
        "databases.could_not_load_game",
        "Partie konnte nicht geladen werden",
    ),
    (
        "databases.this_database_was_opened_read_only_use_save_as_t",
        "Diese Datenbank wurde schreibgeschützt geöffnet. Verwende Speichern unter, um eine Kopie zu exportieren.",
    ),
    ("databases.saving_to_database", "Speichern in Datenbank…"),
    ("databases.saved_to_database", "In Datenbank gespeichert"),
    ("databases.exported_games", "Exportierte Partien:"),
    ("databases.to", "nach"),
    ("databases.deleted_games", "Gelöschte Partien:"),
    ("databases.from", "aus"),
    (
        "databases.the_new_database_already_exists_choose_another_n",
        "Die neue Datenbank existiert bereits. Wähle einen anderen Namen.",
    ),
    ("databases.copied_games", "Kopierte Partien:"),
    ("databases.game_deleted", "Partie gelöscht"),
    ("databases.databases", "Datenbanken"),
    ("databases.games", "Partien"),
    ("databases.working", "Arbeitet…"),
    ("databases.importing", "Importiere:"),
    ("databases.loading_databases", "Lade Datenbanken…"),
    ("databases.no_results", "Keine Ergebnisse"),
    (
        "databases.no_databases_installed",
        "Keine Datenbanken installiert",
    ),
    (
        "databases.add_a_database_to_get_started",
        "Füge eine Datenbank hinzu, um zu beginnen",
    ),
    (
        "databases.check_if_the_file_exists_and_that_it_is_not_corr",
        "Prüfe, ob die Datei existiert und nicht beschädigt ist.",
    ),
    ("databases.reference_database", "Referenzdatenbank"),
    (
        "databases.conversion_required",
        "Konvertierung erforderlich",
    ),
    ("databases.reference", "Referenz"),
    ("databases.read_only", "Schreibgeschützt"),
    (
        "databases.there_was_an_error_loading_this_database",
        "Beim Laden dieser Datenbank ist ein Fehler aufgetreten",
    ),
    ("databases.reason", "Grund"),
    (
        "databases.this_database_uses_an_older_en_croissant_format_",
        "Diese Datenbank verwendet ein älteres En-Croissant-Format. Konvertiere sie, um sie in dieser Version zu verwenden. Eine neue Datenbank wird erstellt und die Originaldatei bleibt erhalten.",
    ),
    ("databases.name", "Name"),
    ("databases.description", "Beschreibung"),
    ("databases.read_only_1", "Schreibgeschützt:"),
    (
        "databases.opened_outside_the_gpui_profile_writing_to_share",
        "außerhalb des GPUI-Profils geöffnet. Schreibzugriffe auf gemeinsame Bibliotheken sind bis zum Migrations-Gate deaktiviert.",
    ),
    ("databases.merge_players", "Spieler zusammenführen"),
    ("databases.batch_delete", "Stapellöschung"),
    ("databases.compact_database", "Datenbank komprimieren"),
    (
        "databases.compact_the_database_to_save_disk_space",
        "Komprimiere die Datenbank, um Speicherplatz zu sparen.",
    ),
    ("databases.add_database", "Datenbank hinzufügen"),
    ("databases.import_pgn", "PGN importieren"),
    ("databases.open_database", "Datenbank öffnen"),
    (
        "databases.click_to_select_the_pgn_file",
        "Klicke, um die PGN-Datei auszuwählen",
    ),
    ("databases.pgn_file", "PGN-Datei"),
    ("databases.delete_database", "Datenbank löschen"),
    (
        "databases.are_you_sure_you_want_to_delete_this_database",
        "Möchtest du diese Datenbank wirklich löschen?",
    ),
    ("databases.players", "Spieler"),
    ("databases.events", "Veranstaltungen"),
    ("databases.delete_games", "Partien löschen"),
    ("databases.copy_games", "Partien kopieren"),
    ("databases.delete_exactly", "Lösche genau"),
    ("databases.games_from", "Partien aus"),
    (
        "databases.this_cannot_be_undone",
        "Dies kann nicht rückgängig gemacht werden.",
    ),
    (
        "databases.choose_where_to_copy",
        "Wähle, wohin kopiert werden soll",
    ),
    ("databases.selected_games", "ausgewählte Partien."),
    ("databases.existing_database", "Vorhandene Datenbank"),
    ("databases.new_database", "Neue Datenbank"),
    ("databases.delete_game", "Partie löschen"),
    (
        "databases.delete_exactly_1_game_from",
        "Lösche genau 1 Partie aus",
    ),
    ("databases.sides", "Seiten"),
    ("databases.result", "Ergebnis"),
    ("databases.loading", "Laden…"),
    ("databases.selected", "ausgewählt"),
    ("databases.site", "Ort"),
    ("databases.no_games_found", "Keine Partien gefunden"),
    ("databases.page", "Seite"),
    ("databases.no_players_found", "Keine Spieler gefunden"),
    ("databases.no_tournaments_found", "Keine Turniere gefunden"),
    ("databases.no_game_selected", "Keine Partie ausgewählt"),
    ("databases.no_player_selected", "Kein Spieler ausgewählt"),
    (
        "databases.processing_player_data",
        "Spielerdaten werden verarbeitet...",
    ),
    ("databases.peak", "Höchstwert"),
    (
        "databases.no_tournament_selected",
        "Kein Turnier ausgewählt",
    ),
    ("databases.games_1", "Partien"),
    ("databases.leaderboard", "Rangliste"),
    ("databases.players_1", "Spieler"),
    ("databases.local", "Lokal"),
    (
        "databases.no_reference_database_selected",
        "Keine Referenzdatenbank ausgewählt.",
    ),
    (
        "databases.add_a_database_and_mark_it_as_the_reference",
        "Füge eine Datenbank hinzu und markiere sie als Referenz.",
    ),
    ("databases.stats", "Statistik"),
    ("databases.matches", "Treffer"),
    ("databases.searching", "Suche…"),
    ("databases.move", "Zug"),
    ("databases.results", "Ergebnisse"),
    ("databases.game_end", "Partieende"),
    ("databases.total", "Gesamt"),
    ("databases.select_game", "Partie auswählen"),
    ("databases.unrated", "Ohne Wertung"),
    ("databases.analyze_game", "Partie analysieren"),
    ("databases.database", "Datenbank"),
    ("databases.editable", "bearbeitbar"),
    ("databases.read_only_2", "schreibgeschützt"),
    ("databases.save_to_database", "In Datenbank speichern"),
    (
        "databases.databases_select_a_database_double_click_or_ente",
        "Datenbanken: Datenbank auswählen, Doppelklick oder Enter öffnet sie · Esc schließt Dialoge",
    ),
    (
        "databases.database_select_rows_with_the_arrow_keys_enter_o",
        "Datenbank: Zeilen mit den Pfeiltasten auswählen · Enter oder Doppelklick öffnet eine Partie · Esc kehrt zu Datenbanken zurück",
    ),
    // Board accessibility.
    ("play.square", "Feld"),
    ("ui.extra_0", "Konto hinzugefügt"),
    ("ui.extra_1", "Konto nicht gefunden"),
    ("ui.extra_2", "Konten"),
    ("ui.extra_3", "Aktivität"),
    ("ui.extra_4", "Hinzufügen"),
    ("ui.extra_5", "Engine hinzufügen"),
    ("ui.extra_6", "Neu hinzufügen"),
    ("ui.extra_7", "Füge eine Engine hinzu, um zu beginnen"),
    ("ui.extra_8", "Alle"),
    (
        "ui.extra_9",
        "Ermöglicht schnelleres Herunterladen von Partien",
    ),
    (
        "ui.extra_10",
        "Möchtest du diese Engine wirklich aus En Croissant entfernen?",
    ),
    ("ui.extra_11", "Autor"),
    ("ui.extra_12", "Binärdatei"),
    ("ui.extra_13", "Blitz"),
    ("ui.extra_14", "Bullet"),
    ("ui.extra_15", "Anmeldung abbrechen"),
    ("ui.extra_16", "Wird abgebrochen…"),
    ("ui.extra_17", "Änderung"),
    ("ui.extra_18", "Chess.com"),
    ("ui.extra_19", "Binärdatei wählen…"),
    ("ui.extra_20", "Klassisch"),
    ("ui.extra_21", "Klicke, um die Binärdatei auszuwählen"),
    ("ui.extra_22", "JSON kopieren"),
    ("ui.extra_23", "Fernschach"),
    ("ui.extra_24", "Anmeldedatenspeicher nicht verfügbar"),
    (
        "ui.keychain_unavailable",
        "Der Schlüsselbund des Systems ist nicht verfügbar, daher kann die Lichess-Anmeldung nicht gespeichert werden. Unter Linux einen Secret-Service-Schlüsselbund wie GNOME Keyring oder KWallet installieren und entsperren.",
    ),
    ("ui.extra_25", "Täglich"),
    ("ui.extra_26", "Optionen erkennen"),
    ("ui.extra_27", "Erkannt"),
    ("ui.extra_28", "UCI-Optionen werden erkannt…"),
    ("ui.extra_29", "Erkenne…"),
    ("ui.extra_30", "Download abgebrochen"),
    (
        "ui.extra_31",
        "Heruntergeladene PGN-Datei wurde nicht gefunden.",
    ),
    ("ui.extra_32", "Partien werden heruntergeladen…"),
    ("ui.extra_33", "Remis"),
    ("ui.extra_34", "Duplizieren"),
    ("ui.extra_35", "JSON bearbeiten"),
    ("ui.extra_36", "Engine-Konfiguration kopiert."),
    ("ui.extra_37", "Engine-Option ausgeführt."),
    ("ui.extra_38", "Engines"),
    ("ui.extra_39", "Gib eine Partie-URL ein"),
    (
        "ui.extra_40",
        "Gib einen Benutzernamen oder Zugangsschlüssel ein",
    ),
    ("ui.extra_41", "Partien konnten nicht geladen werden."),
    ("ui.extra_42", "Aus Datei"),
    ("ui.extra_43", "Partie-URL (Lichess oder Chess.com)"),
    ("ui.extra_44", "Partien heruntergeladen"),
    ("ui.extra_45", "Partien pro Monat"),
    (
        "ui.extra_46",
        "Fasse mehrere Konten eines Spielers zusammen",
    ),
    ("ui.extra_47", "Höchste"),
    ("ui.extra_48", "Importieren"),
    ("ui.extra_49", "Partien werden importiert…"),
    ("ui.extra_50", "Wird importiert…"),
    ("ui.extra_51", "Ungültiges PGN"),
    ("ui.extra_52", "Aktuell"),
    ("ui.extra_53", "Lichess"),
    ("ui.extra_54", "Partien werden geladen…"),
    ("ui.extra_55", "Mit Browser anmelden"),
    ("ui.extra_56", "Niederlagen"),
    ("ui.extra_57", "Engines verwalten"),
    (
        "ui.extra_58",
        "Zug: {input} · Enter zum Spielen · Esc zum Abbrechen",
    ),
    ("ui.extra_59", "Keine Konten verbunden"),
    ("ui.extra_60", "Keine Binärdatei ausgewählt"),
    ("ui.extra_61", "Keine konfigurierbaren UCI-Optionen."),
    ("ui.extra_62", "Keine Engine ausgewählt"),
    ("ui.extra_63", "Keine Partien für diese Zeitkontrolle."),
    (
        "ui.extra_64",
        "Keine Partien mit Wertungen in diesem Zeitraum.",
    ),
    ("ui.extra_65", "Keine Wertungen verfügbar"),
    ("ui.extra_66", "Anzahl der Linien"),
    ("ui.extra_67", "ODER"),
    ("ui.extra_68", "Engines öffnen"),
    ("ui.extra_69", "PGN-Datei öffnen…"),
    ("ui.extra_70", "Übersicht"),
    ("ui.extra_71", "Persönlicher Zugangsschlüssel"),
    ("ui.extra_72", "Spielername"),
    ("ui.extra_73", "Hauptvarianten pro Suche"),
    ("ui.extra_74", "Profilverzeichnis ist nicht verfügbar."),
    ("ui.extra_75", "Öffentliches Konto"),
    ("ui.extra_76", "Rapid"),
    ("ui.extra_77", "Wertungsverlauf"),
    ("ui.extra_78", "Wertungen"),
    ("ui.extra_79", "Wertungen aus Partien · {count} Daten"),
    ("ui.extra_80", "Engine-Optionen werden gelesen"),
    ("ui.extra_81", "Engine entfernen"),
    ("ui.extra_82", "Engine entfernen"),
    ("ui.extra_83", "Auf Standard zurücksetzen"),
    ("ui.extra_84", "Engine-Option ausführen"),
    ("ui.extra_85", "Engine-Option wird ausgeführt"),
    ("ui.extra_86", "Speichern"),
    ("ui.extra_87", "Suchen"),
    ("ui.extra_88", "Syzygy-Tabellenbasen-Ordner auswählen"),
    ("ui.extra_89", "Engine-Binärdatei auswählen"),
    ("ui.extra_90", "Datei auswählen"),
    ("ui.extra_91", "Einstellungen werden nicht gespeichert"),
    ("ui.extra_92", "Anmeldung abgebrochen"),
    ("ui.extra_93", "Abgemeldet"),
    ("ui.extra_94", "Anmeldung läuft…"),
    ("ui.extra_95", "Im System-Anmeldedatenspeicher gespeichert"),
    (
        "ui.extra_96",
        "Der gespeicherte Zugangsschlüssel konnte nicht entfernt werden.",
    ),
    (
        "ui.extra_97",
        "Diese Aktion kann nicht rückgängig gemacht werden.",
    ),
    ("ui.extra_98", "Zeitkontrolle"),
    ("ui.extra_99", "UCI-Optionen wurden noch nicht erkannt."),
    ("ui.extra_100", "UCI-Optionen aktualisiert."),
    ("ui.extra_101", "UltraBullet"),
    ("ui.extra_102", "Unbenannte Engine"),
    ("ui.extra_103", "Benutzername"),
    ("ui.extra_104", "Benutzername ist erforderlich"),
    ("ui.extra_105", "Version"),
    ("ui.extra_106", "Tastenkürzel anzeigen und ändern"),
    ("ui.extra_107", "Website"),
    ("ui.extra_108", "Siege"),
    ("ui.extra_109", "accounts-add"),
    ("ui.extra_110", "authentifiziert"),
    ("ui.extra_111", "verbunden"),
    ("ui.extra_112", "fest"),
    ("ui.extra_113", "letzte Aktualisierung: {date}"),
    ("ui.extra_114", "Optionen"),
    ("ui.extra_115", "gespeichert"),
    ("ui.extra_116", "Engine wählen…"),
    ("ui.extra_117", "UCI-Engine wählen…"),
    ("ui.extra_118", "Füge eine Engine hinzu, um zu beginnen"),
    (
        "ui.extra_119",
        "Engines: lokale UCI-Engine hinzufügen, Optionen bearbeiten oder entfernen · Esc schließt Dialoge",
    ),
    (
        "ui.extra_120",
        "Konten: Lichess- oder Chess.com-Konto hinzufügen, Partien herunterladen oder Partie-URL importieren · Esc schließt Dialoge",
    ),
    ("ui.extra_121", "Standard-PV-Linien"),
    ("gpui_sound", "Ton"),
    ("gpui_sound_desc", "Zug-Sound-Paket und Lautstärke wählen"),
    ("gpui_sound_collection", "Sound-Paket"),
    (
        "gpui_sound_collection_desc",
        "Soundpaket für Züge auf dem Brett",
    ),
    ("gpui_volume", "Lautstärke"),
    ("gpui_volume_desc", "Lautstärke der Zug-Sounds mit Vorschau"),
    ("gpui_futuristic", "Futuristisch"),
    ("gpui_lisp", "Lisp"),
    ("gpui_nes", "NES"),
    ("gpui_piano", "Klavier"),
    ("gpui_robot", "Roboter"),
    ("gpui_sfx", "SFX"),
    ("gpui_woodland", "Wald"),
    ("gpui_import", "Importieren"),
    ("gpui_import_title", "Import aus En Croissant (Tauri)"),
    (
        "gpui_import_desc",
        "Einstellungen, Tabs, Engines und Übungsdecks aus der Tauri-App übernehmen",
    ),
    (
        "gpui_import_intro",
        "Einstellungen, Tabs, Engines und Übungsdecks aus einem En-Croissant-(Tauri)-Export importieren. Das Tauri-Profil wird nur gelesen, nie verändert.",
    ),
    (
        "gpui_import_path_placeholder",
        "Pfad zu Snapshot-JSON oder Tauri-Ordner",
    ),
    ("gpui_import_source_aria", "Pfad der Migrationsquelle"),
    ("gpui_load_path", "Pfad laden"),
    ("gpui_choose_export", "Exportdatei wählen…"),
    ("gpui_choose_tauri_folder", "Tauri-Ordner wählen…"),
    ("gpui_choose_export_prompt", "Export-JSON wählen"),
    ("gpui_choose_tauri_prompt", "Tauri-App-Datenordner wählen"),
    (
        "gpui_enter_path",
        "Pfad zu einer Exportdatei oder einem Tauri-Ordner eingeben",
    ),
    (
        "gpui_could_not_read",
        "Migrationsquelle konnte nicht gelesen werden",
    ),
    ("gpui_import_failed", "Import fehlgeschlagen"),
    ("gpui_profile_unavailable", "Profilordner nicht verfügbar"),
    ("gpui_migration_failed", "Migration fehlgeschlagen"),
    ("gpui_nothing_listed", "Nichts aufgeführt"),
    ("gpui_not_yet_supported", "Noch nicht unterstützt"),
    ("gpui_obsolete", "Veraltet"),
    ("gpui_imported", "Importiert"),
    ("gpui_skipped", "Übersprungen"),
    ("gpui_unsupported", "Nicht unterstützt"),
    ("gpui_notation", "Notation"),
    ("gpui_shortcuts", "Tastenkürzel"),
    ("gpui_tabs", "Tabs"),
    ("gpui_practice_decks", "Übungsdecks"),
    ("gpui_apply_import", "Import übernehmen"),
    ("gpui_import_complete", "Import abgeschlossen"),
    ("gpui_no_preview", "Noch keine Importvorschau"),
    (
        "gpui_no_preview_desc",
        "Exportdatei oder Tauri-Ordner oben wählen, um den Import anzuzeigen.",
    ),
    (
        "gpui_retry_hint",
        "„Übersprungene erneut versuchen“ liest die gleiche Quelle nach dem Beheben fehlender Pfade oder Ordner neu ein.",
    ),
    ("gpui_retry_skipped", "Übersprungene erneut versuchen"),
    ("gpui_importing_game", "Partie wird importiert…"),
    ("gpui_imported_link", "Spiel-Link importiert."),
    ("gpui_files_title", "Dateien"),
    ("gpui_files_no_selection", "Keine Datei ausgewählt"),
    ("gpui_files_no_games", "Keine Partien in dieser Datei"),
    ("gpui_files_no_moves", "Keine Züge"),
    ("gpui_files_file_type", "Dateityp"),
    ("gpui_files_game", "Partie"),
    ("gpui_files_repertoire", "Repertoire"),
    ("gpui_files_tournament", "Turnier"),
    ("gpui_files_puzzle", "Puzzle"),
    ("gpui_files_other", "Andere"),
    (
        "gpui_files_delete_question",
        "Bist du sicher, dass du {fileName} löschen möchtest?",
    ),
    ("gpui_files_delete_search", "Dokumentordner wählen"),
    (
        "gpui_files_empty_hint",
        "Erstelle eine Datei oder einen Ordner, um zu beginnen",
    ),
    (
        "gpui_files_open_folder_failed",
        "Ordner konnte nicht geöffnet werden",
    ),
    (
        "gpui_files_delete_file_warning",
        "Dadurch werden die PGN und ihre .info-Metadaten dauerhaft gelöscht. Dies kann nicht rückgängig gemacht werden.",
    ),
    (
        "gpui_files_delete_dir_warning",
        "Dadurch werden der Ordner und alle Inhalte dauerhaft gelöscht. Dies kann nicht rückgängig gemacht werden.",
    ),
    ("gpui_files_items", "{count} Einträge"),
    ("gpui_files_game_one", "1 Partie"),
    ("gpui_files_game_many", "{count} Partien"),
    ("gpui_files_exists", "Datei existiert bereits"),
    ("gpui_files_not_found", "Datei nicht gefunden"),
    ("gpui_files_invalid_name", "Ungültiger Dateiname"),
    ("gpui_files_not_regular", "Keine reguläre Datei"),
    ("gpui_practice_again", "Erneut"),
    ("gpui_practice_hard", "Schwer"),
    ("gpui_practice_good", "Gut"),
    ("gpui_practice_easy", "Leicht"),
    ("gpui_practice_due", "Fällig"),
    ("gpui_practice_practiced", "Geübt"),
    ("gpui_practice_unseen", "Ungesehen"),
    ("gpui_practice_correct", "Richtig"),
    ("gpui_practice_progress", "Fortschritt"),
    ("gpui_practice_deck_synced", "Deck synchronisiert"),
    (
        "gpui_practice_sync_added",
        "{{number}} neue Stellungen hinzugefügt",
    ),
    (
        "gpui_practice_sync_removed",
        "{{number}} Stellungen entfernt",
    ),
    ("gpui_practice_reset_title", "Eröffnungsdaten zurücksetzen"),
    (
        "gpui_practice_reset_desc",
        "Bist du sicher, dass du die Eröffnungsdaten für \"{name}\" zurücksetzen möchtest? Der gesamte Lernfortschritt geht verloren.",
    ),
    ("gpui_practice_how_difficult", "Wie schwer war es?"),
    (
        "gpui_practice_keyboard_hint",
        "Drücke 1–4 für eine schnelle Bewertung",
    ),
    (
        "gpui_practice_make_move",
        "Mach deinen Zug auf dem Brett...",
    ),
    ("gpui_practice_correct_move", "Der richtige Zug war {move}"),
    (
        "gpui_practice_practiced_all",
        "Du hast alle Stellungen geübt.",
    ),
    (
        "gpui_practice_next_review",
        "Die nächste Wiederholung ist am",
    ),
    (
        "gpui_practice_no_positions",
        "Es gibt keine Stellungen zum Üben. Füge im Erstellen-Tab Züge zu deinem Repertoire hinzu.",
    ),
    (
        "gpui_practice_off_position",
        "Du hast dich von der Übungsstellung wegbewegt.",
    ),
    (
        "gpui_practice_no_positions_yet",
        "Du hast noch keine Stellungen zum Üben hinzugefügt.",
    ),
    ("gpui_practice_no_logs", "Noch keine Protokolle"),
    ("gpui_practice_settings", "Übungseinstellungen"),
    (
        "gpui_practice_auto_difficulty",
        "Schwierigkeit automatisch wählen",
    ),
    ("gpui_practice_repertoire_depth", "Repertoiretiefe"),
    (
        "gpui_practice_repertoire_depth_desc",
        "Mindestanzahl Partien, damit ein Zug als relevant gilt",
    ),
    ("gpui_practice_side", "Übungsseite:"),
    ("gpui_practice_total_moves", "Züge insgesamt"),
    ("gpui_practice_leaf_nodes", "Blattknoten"),
    ("gpui_practice_max_depth", "Maximale Tiefe"),
    ("gpui_practice_start_path", "Startzug-Pfad:"),
    (
        "gpui_practice_build_hint",
        "Spiele einige Züge und markiere die Startstellung, sobald du die gewünschte Eröffnungsposition erreichst.",
    ),
    (
        "gpui_practice_no_ref_db",
        "Wähle eine Referenzdatenbank aus, um die Erstellen-Ansicht zu verwenden.",
    ),
    ("gpui_practice_ref_db", "Referenzdatenbank ausgewählt"),
    ("gpui_practice_position_moves", "Züge an dieser Stellung"),
    (
        "gpui_practice_no_moves",
        "Keine Züge in der Referenzdatenbank für diese Stellung gefunden.",
    ),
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
        "Tapez un coup (e2e4) puis Entrée · Tab pour les commentaires · Ctrl/Cmd+S enregistre dans le fichier · Enregistrer sous crée une copie",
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
        "Aucune évaluation pour l’instant — générez un rapport ou ajoutez des commentaires PGN [%eval ...].",
    ),
    ("report.start", "Début"),
    ("report.no_value", "—"),
    ("report.generate", "Générer le rapport"),
    ("report.generating", "Génération du rapport"),
    ("report.generated", "Rapport généré"),
    ("report.cancelling", "Annulation…"),
    ("report.cancelled", "Rapport annulé."),
    ("report.positions", "{done} sur {total} positions"),
    ("report.engine_required", "Un moteur est requis"),
    (
        "report.invalid_value",
        "La valeur doit être un nombre positif",
    ),
    ("report.reversed", "Analyse inversée"),
    (
        "report.reversed_desc",
        "Analysez la partie en partant du dernier coup.",
    ),
    ("report.annotate_novelties", "Annoter les nouveautés"),
    (
        "report.annotate_novelties_desc",
        "Ajoutez un commentaire à la première position absente de la base de données de référence.",
    ),
    ("report.show_variations", "Afficher les variantes"),
    (
        "report.show_variations_desc",
        "Ajoutez les meilleures lignes de continuation pour les erreurs.",
    ),
    (
        "report.ref_db_required",
        "Aucune base de données de référence sélectionnée. Sélectionnez-en une d’abord sur la page des bases de données",
    ),
    ("report.engine_error", "Erreur du moteur"),
    ("report.engine_disconnected", "Moteur déconnecté"),
    ("report.engine_timeout", "Le handshake UCI a expiré"),
    ("report.failed", "Échec du rapport"),
    ("report.analysis_cancelled", "Analyse annulée"),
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
    ("play.chess", "Jouer aux échecs"),
    ("play.button", "Jouer"),
    ("play.play_desc", "Jouer contre un moteur ou un ami"),
    ("play.abandonment", "Abandon de partie"),
    ("play.abort", "Annuler"),
    ("play.accept_draw", "Accepter la nulle"),
    ("play.analyze", "Analyser"),
    ("play.black_clock", "Horloge des Noirs"),
    ("play.black_to_move", "Trait aux Noirs"),
    ("play.white_to_move", "Trait aux Blancs"),
    ("play.checkmate", "Mat"),
    ("play.choose_engine", "Choisir un moteur"),
    ("play.choose_book", "Choisir un livre d'ouvertures"),
    (
        "play.choose_book_file",
        "Choisir un fichier de livre d'ouvertures",
    ),
    (
        "play.choose_book_ellipsis",
        "Choisir un livre d'ouvertures…",
    ),
    ("play.choose_book_button", "Choisir un livre…"),
    ("play.decline", "Refuser"),
    ("play.depth", "Profondeur"),
    ("play.nodes", "Nœuds"),
    ("play.time", "Temps"),
    ("play.draw_agreement", "Accord de nulle"),
    ("play.enable_book", "Activer le livre d'ouvertures"),
    ("play.engine_logs", "Journaux du moteur"),
    ("play.start_failed", "Impossible de démarrer la partie"),
    ("play.fifty_move", "Règle des 50 coups"),
    ("play.gui", "GUI"),
    ("play.game_aborted", "Partie annulée"),
    ("play.game_over", "Partie terminée"),
    ("play.human", "Humain"),
    ("play.increment_s", "Incrément (s)"),
    ("play.insufficient_material", "Matériel insuffisant"),
    (
        "play.invalid_engine_setting",
        "Paramètre du moteur invalide",
    ),
    ("play.invalid_start", "Position de départ invalide"),
    ("play.invalid_time", "Cadence invalide"),
    ("play.live_game", "Partie en direct"),
    ("play.logs", "Journaux"),
    ("play.max_plies", "Demi-coups max."),
    ("play.minutes", "Minutes"),
    ("play.move_rejected", "Coup refusé"),
    ("play.moves_count", "Coups :"),
    ("play.new_game", "Nouvelle partie"),
    (
        "play.no_engine_logs",
        "Aucun journal du moteur pour l'instant",
    ),
    ("play.no_engines", "Aucun moteur enregistré"),
    ("play.no_moves", "Aucun coup pour l'instant"),
    ("play.offer_draw", "Proposer la nulle"),
    ("play.player", "Joueur"),
    ("play.player1_increment", "Incrément joueur 1 en secondes"),
    ("play.player1_minutes", "Minutes du joueur 1"),
    ("play.player1_go", "Réglage du moteur joueur 1"),
    ("play.player2_increment", "Incrément joueur 2 en secondes"),
    ("play.player2_minutes", "Minutes du joueur 2"),
    ("play.player2_go", "Réglage du moteur joueur 2"),
    ("play.polyglot_max", "Demi-coups max. Polyglot"),
    ("play.premove_queued", "Premove programmé :"),
    ("play.premove", "Premove :"),
    ("play.random", "Aléatoire"),
    ("play.refresh", "Actualiser"),
    ("play.resign", "Abandonner"),
    ("play.resignation", "Abandon"),
    ("play.same_as_player1", "Identique au joueur 1"),
    ("play.same_time", "Même cadence"),
    ("play.seconds", "Secondes"),
    ("play.stalemate", "Pat"),
    ("play.standard", "Standard"),
    (
        "play.start_hint",
        "Lancez une partie pour voir les coups et les horloges.",
    ),
    ("play.start_game", "Lancer la partie"),
    ("play.start_playing", "Commencer à jouer"),
    ("play.starting_fen", "FEN de départ"),
    ("play.starting_position_fen", "FEN de la position de départ"),
    ("play.starting_game", "Démarrage de la partie…"),
    ("play.starting_position", "Position de départ"),
    ("play.swap_sides", "Échanger les côtés"),
    ("play.take_back", "Reprendre le coup"),
    ("play.threefold", "Triple répétition"),
    ("play.time_ms", "Temps (ms)"),
    ("play.timeout", "Temps écoulé"),
    ("play.unlimited", "Illimité"),
    ("play.value", "Valeur"),
    ("play.white_clock", "Horloge des Blancs"),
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
    // Databases page.
    (
        "databases.the_aix_extension_could_not_be_loaded_on_this_pl",
        "L’extension AIX n’a pas pu être chargée sur cette plateforme.",
    ),
    (
        "databases.aixchess_duckdb_extension_was_not_found_next_to_",
        "aixchess.duckdb_extension est introuvable à côté des ressources de l’application.",
    ),
    ("databases.any_result", "Tout résultat"),
    (
        "databases.use_dates_in_yyyy_mm_dd_format",
        "Utilisez des dates au format AAAA-MM-JJ.",
    ),
    ("databases.invalid_elo_range", "Plage ELO invalide"),
    ("databases.operation_cancelled", "Opération annulée"),
    (
        "databases.position_search_needs_the_aix_extension_which_is",
        "La recherche de position nécessite l’extension AIX, indisponible sur cette plateforme.",
    ),
    ("databases.unknown", "Inconnu"),
    (
        "databases.database_storage_error",
        "Erreur de stockage de la base de données",
    ),
    (
        "databases.database_settings_invalid",
        "Paramètres de base de données invalides",
    ),
    (
        "databases.select_pgn_files",
        "Sélectionner des fichiers PGN",
    ),
    (
        "databases.open_database_file",
        "Ouvrir un fichier de base de données",
    ),
    (
        "databases.select_a_duckdb_or_db3_database_file",
        "Sélectionnez un fichier de base de données .duckdb ou .db3.",
    ),
    ("databases.name_is_required", "Le nom est requis"),
    ("databases.path_is_required", "Le chemin est requis"),
    ("databases.name_already_used", "Nom déjà utilisé"),
    ("databases.database_error", "Erreur de base de données"),
    ("databases.imported_games", "Parties importées :"),
    ("databases.database_converted", "Base de données convertie"),
    ("databases.added_games", "Parties ajoutées :"),
    ("databases.import_cancelled", "Importation annulée."),
    (
        "databases.this_database_was_opened_read_only_outside_the_g",
        "Cette base de données a été ouverte en lecture seule hors du profil GPUI.",
    ),
    (
        "databases.database_info_saved",
        "Informations de la base de données enregistrées",
    ),
    (
        "databases.close_games_opened_from_this_database_before_com",
        "Fermez les parties ouvertes depuis cette base de données avant de la compacter.",
    ),
    ("databases.database_compacted", "Base de données compactée"),
    (
        "databases.duplicate_games_removed",
        "Parties en double supprimées",
    ),
    ("databases.empty_games_removed", "Parties vides supprimées"),
    (
        "databases.enter_two_different_player_names",
        "Saisissez deux noms de joueurs différents.",
    ),
    ("databases.players_merged", "Joueurs fusionnés"),
    ("databases.database_deleted", "Base de données supprimée"),
    ("databases.export_failed", "Échec de l’exportation"),
    (
        "databases.choose_a_new_output_file_existing_files_are_not_",
        "Choisissez un nouveau fichier de sortie ; les fichiers existants ne sont pas écrasés.",
    ),
    ("databases.exported_to", "Exporté vers"),
    (
        "databases.no_database_selected",
        "Aucune base de données sélectionnée",
    ),
    (
        "databases.the_start_date_must_be_before_the_end_date",
        "La date de début doit précéder la date de fin.",
    ),
    (
        "databases.could_not_load_game",
        "Impossible de charger la partie",
    ),
    (
        "databases.this_database_was_opened_read_only_use_save_as_t",
        "Cette base de données a été ouverte en lecture seule. Utilisez Enregistrer sous pour exporter une copie.",
    ),
    (
        "databases.saving_to_database",
        "Enregistrement dans la base de données…",
    ),
    (
        "databases.saved_to_database",
        "Enregistré dans la base de données",
    ),
    ("databases.exported_games", "Parties exportées :"),
    ("databases.to", "vers"),
    ("databases.deleted_games", "Parties supprimées :"),
    ("databases.from", "de"),
    (
        "databases.the_new_database_already_exists_choose_another_n",
        "La nouvelle base de données existe déjà. Choisissez un autre nom.",
    ),
    ("databases.copied_games", "Parties copiées :"),
    ("databases.game_deleted", "Partie supprimée"),
    ("databases.databases", "Bases de données"),
    ("databases.games", "parties"),
    ("databases.working", "Traitement…"),
    ("databases.importing", "Importation :"),
    (
        "databases.loading_databases",
        "Chargement des bases de données…",
    ),
    ("databases.no_results", "Aucun résultat"),
    (
        "databases.no_databases_installed",
        "Aucune base de données installée",
    ),
    (
        "databases.add_a_database_to_get_started",
        "Ajoutez une base de données pour commencer",
    ),
    (
        "databases.check_if_the_file_exists_and_that_it_is_not_corr",
        "Vérifiez que le fichier existe et qu’il n’est pas corrompu.",
    ),
    (
        "databases.reference_database",
        "Base de données de référence",
    ),
    ("databases.conversion_required", "Conversion requise"),
    ("databases.reference", "Référence"),
    ("databases.read_only", "Lecture seule"),
    (
        "databases.there_was_an_error_loading_this_database",
        "Une erreur est survenue lors du chargement de cette base de données",
    ),
    ("databases.reason", "Raison"),
    (
        "databases.this_database_uses_an_older_en_croissant_format_",
        "Cette base de données utilise un ancien format En Croissant. Convertissez-la pour l’utiliser dans cette version. Une nouvelle base de données sera créée et le fichier d’origine sera conservé.",
    ),
    ("databases.name", "Nom"),
    ("databases.description", "Description"),
    ("databases.read_only_1", "Lecture seule :"),
    (
        "databases.opened_outside_the_gpui_profile_writing_to_share",
        "ouverte hors du profil GPUI. L’écriture dans les bibliothèques partagées est désactivée jusqu’à la validation de la migration.",
    ),
    ("databases.merge_players", "Fusionner les joueurs"),
    ("databases.batch_delete", "Suppression par lot"),
    ("databases.compact_database", "Compacter la base de données"),
    (
        "databases.compact_the_database_to_save_disk_space",
        "Compactez la base de données pour libérer de l’espace disque.",
    ),
    ("databases.add_database", "Ajouter une base de données"),
    ("databases.import_pgn", "Importer un PGN"),
    ("databases.open_database", "Ouvrir une base de données"),
    (
        "databases.click_to_select_the_pgn_file",
        "Cliquez pour sélectionner le fichier PGN",
    ),
    ("databases.pgn_file", "Fichier PGN"),
    ("databases.delete_database", "Supprimer la base de données"),
    (
        "databases.are_you_sure_you_want_to_delete_this_database",
        "Voulez-vous vraiment supprimer cette base de données ?",
    ),
    ("databases.players", "joueurs"),
    ("databases.events", "événements"),
    ("databases.delete_games", "Supprimer des parties"),
    ("databases.copy_games", "Copier des parties"),
    ("databases.delete_exactly", "Supprimer exactement"),
    ("databases.games_from", "parties de"),
    (
        "databases.this_cannot_be_undone",
        "Cette action est irréversible.",
    ),
    ("databases.choose_where_to_copy", "Choisissez où copier"),
    ("databases.selected_games", "parties sélectionnées."),
    ("databases.existing_database", "Base de données existante"),
    ("databases.new_database", "Nouvelle base de données"),
    ("databases.delete_game", "Supprimer la partie"),
    (
        "databases.delete_exactly_1_game_from",
        "Supprimer exactement 1 partie de",
    ),
    ("databases.sides", "Côtés"),
    ("databases.result", "Résultat"),
    ("databases.loading", "Chargement…"),
    ("databases.selected", "sélectionnées"),
    ("databases.site", "Site"),
    ("databases.no_games_found", "Aucune partie trouvée"),
    ("databases.page", "Page"),
    ("databases.no_players_found", "Aucun joueur trouvé"),
    ("databases.no_tournaments_found", "Aucun tournoi trouvé"),
    ("databases.no_game_selected", "Aucune partie sélectionnée"),
    ("databases.no_player_selected", "Aucun joueur sélectionné"),
    (
        "databases.processing_player_data",
        "Traitement des données du joueur...",
    ),
    ("databases.peak", "Record"),
    (
        "databases.no_tournament_selected",
        "Aucun tournoi sélectionné",
    ),
    ("databases.games_1", "Parties"),
    ("databases.leaderboard", "Classement"),
    ("databases.players_1", "Joueurs"),
    ("databases.local", "Local"),
    (
        "databases.no_reference_database_selected",
        "Aucune base de données de référence sélectionnée.",
    ),
    (
        "databases.add_a_database_and_mark_it_as_the_reference",
        "Ajoutez une base de données et marquez-la comme référence.",
    ),
    ("databases.stats", "Statistiques"),
    ("databases.matches", "correspondances"),
    ("databases.searching", "Recherche…"),
    ("databases.move", "Coup"),
    ("databases.results", "Résultats"),
    ("databases.game_end", "Fin de partie"),
    ("databases.total", "Total"),
    ("databases.select_game", "Sélectionner la partie"),
    ("databases.unrated", "Non classé"),
    ("databases.analyze_game", "Analyser la partie"),
    ("databases.database", "Base de données"),
    ("databases.editable", "modifiable"),
    ("databases.read_only_2", "lecture seule"),
    (
        "databases.save_to_database",
        "Enregistrer dans la base de données",
    ),
    (
        "databases.databases_select_a_database_double_click_or_ente",
        "Bases de données : sélectionnez une base, double-cliquez ou Entrée pour l’ouvrir · Échap ferme les dialogues",
    ),
    (
        "databases.database_select_rows_with_the_arrow_keys_enter_o",
        "Base de données : sélectionnez les lignes avec les flèches · Entrée ou double-clic ouvre une partie · Échap revient aux bases de données",
    ),
    // Board accessibility.
    ("play.square", "Case"),
    ("ui.extra_0", "Compte ajouté"),
    ("ui.extra_1", "Compte introuvable"),
    ("ui.extra_2", "Comptes"),
    ("ui.extra_3", "Activité"),
    ("ui.extra_4", "Ajouter"),
    ("ui.extra_5", "Ajouter un moteur"),
    ("ui.extra_6", "Ajouter"),
    ("ui.extra_7", "Ajoutez un moteur pour commencer"),
    ("ui.extra_8", "Toutes"),
    (
        "ui.extra_9",
        "Permet des téléchargements de parties plus rapides",
    ),
    (
        "ui.extra_10",
        "Voulez-vous vraiment retirer ce moteur d’En Croissant ?",
    ),
    ("ui.extra_11", "Auteur"),
    ("ui.extra_12", "Fichier binaire"),
    ("ui.extra_13", "Blitz"),
    ("ui.extra_14", "Bullet"),
    ("ui.extra_15", "Annuler la connexion"),
    ("ui.extra_16", "Annulation…"),
    ("ui.extra_17", "Variation"),
    ("ui.extra_18", "Chess.com"),
    ("ui.extra_19", "Choisir un binaire…"),
    ("ui.extra_20", "Classique"),
    (
        "ui.extra_21",
        "Cliquez pour sélectionner le fichier binaire",
    ),
    ("ui.extra_22", "Copier le JSON"),
    ("ui.extra_23", "Correspondance"),
    ("ui.extra_24", "Stockage des identifiants indisponible"),
    (
        "ui.keychain_unavailable",
        "Le trousseau du système est indisponible ; la connexion Lichess ne peut donc pas être enregistrée. Sous Linux, installez et déverrouillez un trousseau Secret Service comme GNOME Keyring ou KWallet.",
    ),
    ("ui.extra_25", "Quotidien"),
    ("ui.extra_26", "Détecter les options"),
    ("ui.extra_27", "Détecté"),
    ("ui.extra_28", "Détection des options UCI…"),
    ("ui.extra_29", "Détection…"),
    ("ui.extra_30", "Téléchargement annulé"),
    ("ui.extra_31", "Fichier PGN téléchargé introuvable."),
    ("ui.extra_32", "Téléchargement des parties…"),
    ("ui.extra_33", "Nulles"),
    ("ui.extra_34", "Dupliquer"),
    ("ui.extra_35", "Modifier le JSON"),
    ("ui.extra_36", "Configuration du moteur copiée."),
    ("ui.extra_37", "Option du moteur exécutée."),
    ("ui.extra_38", "Moteurs"),
    ("ui.extra_39", "Saisissez l’URL d’une partie"),
    (
        "ui.extra_40",
        "Saisissez un nom d’utilisateur ou un jeton d’accès",
    ),
    ("ui.extra_41", "Impossible de récupérer les parties."),
    ("ui.extra_42", "Depuis un fichier"),
    ("ui.extra_43", "URL de la partie (Lichess ou Chess.com)"),
    ("ui.extra_44", "Parties téléchargées"),
    ("ui.extra_45", "Parties par mois"),
    (
        "ui.extra_46",
        "Regrouper plusieurs comptes d’un même joueur",
    ),
    ("ui.extra_47", "Maximum"),
    ("ui.extra_48", "Importer"),
    ("ui.extra_49", "Importation des parties…"),
    ("ui.extra_50", "Importation…"),
    ("ui.extra_51", "PGN invalide"),
    ("ui.extra_52", "Dernier"),
    ("ui.extra_53", "Lichess"),
    ("ui.extra_54", "Chargement des parties…"),
    ("ui.extra_55", "Se connecter avec le navigateur"),
    ("ui.extra_56", "Défaites"),
    ("ui.extra_57", "Gérer les moteurs"),
    (
        "ui.extra_58",
        "Coup : {input} · Entrée pour jouer · Échap pour annuler",
    ),
    ("ui.extra_59", "Aucun compte connecté"),
    ("ui.extra_60", "Aucun binaire sélectionné"),
    ("ui.extra_61", "Aucune option UCI configurable."),
    ("ui.extra_62", "Aucun moteur sélectionné"),
    ("ui.extra_63", "Aucune partie pour cette cadence."),
    (
        "ui.extra_64",
        "Aucune partie avec classement sur cette période.",
    ),
    ("ui.extra_65", "Aucune évaluation disponible"),
    ("ui.extra_66", "Nombre de lignes"),
    ("ui.extra_67", "OU"),
    ("ui.extra_68", "Ouvrir les moteurs"),
    ("ui.extra_69", "Ouvrir un fichier PGN…"),
    ("ui.extra_70", "Vue d’ensemble"),
    ("ui.extra_71", "Jeton d’accès personnel"),
    ("ui.extra_72", "Nom du joueur"),
    (
        "ui.extra_73",
        "Variantes principales demandées par recherche",
    ),
    (
        "ui.extra_74",
        "Le répertoire de profil n’est pas disponible.",
    ),
    ("ui.extra_75", "Compte public"),
    ("ui.extra_76", "Rapide"),
    ("ui.extra_77", "Historique du classement"),
    ("ui.extra_78", "Classements"),
    (
        "ui.extra_79",
        "Classements issus des parties · {count} dates",
    ),
    ("ui.extra_80", "Lecture des options du moteur"),
    ("ui.extra_81", "Retirer le moteur"),
    ("ui.extra_82", "Retirer le moteur"),
    ("ui.extra_83", "Rétablir les valeurs par défaut"),
    ("ui.extra_84", "Exécuter l’option du moteur"),
    ("ui.extra_85", "Exécution de l’option du moteur"),
    ("ui.extra_86", "Enregistrer"),
    ("ui.extra_87", "Rechercher"),
    ("ui.extra_88", "Sélectionner les dossiers de tables Syzygy"),
    ("ui.extra_89", "Sélectionner le binaire du moteur"),
    ("ui.extra_90", "Sélectionner un fichier"),
    ("ui.extra_91", "Les paramètres ne sont pas enregistrés"),
    ("ui.extra_92", "Connexion annulée"),
    ("ui.extra_93", "Déconnecté"),
    ("ui.extra_94", "Connexion…"),
    (
        "ui.extra_95",
        "Stocké dans le gestionnaire d’identifiants du système",
    ),
    (
        "ui.extra_96",
        "L’identifiant stocké n’a pas pu être supprimé.",
    ),
    ("ui.extra_97", "Cette action est irréversible."),
    ("ui.extra_98", "Cadence"),
    (
        "ui.extra_99",
        "Les options UCI n’ont pas encore été détectées.",
    ),
    ("ui.extra_100", "Options UCI mises à jour."),
    ("ui.extra_101", "UltraBullet"),
    ("ui.extra_102", "Moteur sans nom"),
    ("ui.extra_103", "Nom d’utilisateur"),
    ("ui.extra_104", "Le nom d’utilisateur est requis"),
    ("ui.extra_105", "Version"),
    (
        "ui.extra_106",
        "Afficher et modifier les raccourcis clavier",
    ),
    ("ui.extra_107", "Site web"),
    ("ui.extra_108", "Victoires"),
    ("ui.extra_109", "accounts-add"),
    ("ui.extra_110", "authentifiés"),
    ("ui.extra_111", "connectés"),
    ("ui.extra_112", "fixe"),
    ("ui.extra_113", "dernière mise à jour : {date}"),
    ("ui.extra_114", "options"),
    ("ui.extra_115", "enregistrés"),
    ("ui.extra_116", "Choisir un moteur…"),
    ("ui.extra_117", "Choisir un moteur UCI…"),
    ("ui.extra_118", "Ajoutez un moteur pour commencer"),
    (
        "ui.extra_119",
        "Moteurs : ajoutez un moteur UCI local, modifiez ses options ou supprimez-le · Échap ferme les dialogues",
    ),
    (
        "ui.extra_120",
        "Comptes : ajoutez un compte Lichess ou Chess.com, téléchargez des parties ou importez une URL · Échap ferme les dialogues",
    ),
    ("ui.extra_121", "Lignes PV par défaut"),
    ("gpui_sound", "Son"),
    (
        "gpui_sound_desc",
        "Choisir le pack de sons des coups et le volume",
    ),
    ("gpui_sound_collection", "Pack de sons"),
    (
        "gpui_sound_collection_desc",
        "Pack de sons utilisé pour les coups",
    ),
    ("gpui_volume", "Volume"),
    ("gpui_volume_desc", "Volume des sons des coups avec aperçu"),
    ("gpui_futuristic", "Futuriste"),
    ("gpui_lisp", "Lisp"),
    ("gpui_nes", "NES"),
    ("gpui_piano", "Piano"),
    ("gpui_robot", "Robot"),
    ("gpui_sfx", "SFX"),
    ("gpui_woodland", "Forêt"),
    ("gpui_import", "Importer"),
    ("gpui_import_title", "Importer depuis En Croissant (Tauri)"),
    (
        "gpui_import_desc",
        "Importer les préférences, onglets, moteurs et paquets d’entraînement de l’application Tauri",
    ),
    (
        "gpui_import_intro",
        "Importer les préférences, onglets, moteurs et paquets d’entraînement depuis un export En Croissant (Tauri). Le profil Tauri est uniquement lu, jamais modifié.",
    ),
    (
        "gpui_import_path_placeholder",
        "Chemin du JSON ou du dossier Tauri",
    ),
    (
        "gpui_import_source_aria",
        "Chemin de la source de migration",
    ),
    ("gpui_load_path", "Charger le chemin"),
    ("gpui_choose_export", "Choisir un fichier d’export…"),
    ("gpui_choose_tauri_folder", "Choisir un dossier Tauri…"),
    ("gpui_choose_export_prompt", "Choisir le JSON d’export"),
    (
        "gpui_choose_tauri_prompt",
        "Choisir le dossier de données Tauri",
    ),
    (
        "gpui_enter_path",
        "Saisissez un chemin vers un fichier d’export ou un dossier Tauri",
    ),
    (
        "gpui_could_not_read",
        "Impossible de lire la source de migration",
    ),
    ("gpui_import_failed", "Échec de l’import"),
    ("gpui_profile_unavailable", "Dossier de profil indisponible"),
    ("gpui_migration_failed", "Échec de la migration"),
    ("gpui_nothing_listed", "Aucun élément"),
    ("gpui_not_yet_supported", "Pas encore pris en charge"),
    ("gpui_obsolete", "Obsolète"),
    ("gpui_imported", "Importés"),
    ("gpui_skipped", "Ignorés"),
    ("gpui_unsupported", "Non pris en charge"),
    ("gpui_notation", "Notation"),
    ("gpui_shortcuts", "Raccourcis"),
    ("gpui_tabs", "Onglets"),
    ("gpui_practice_decks", "Paquets d’entraînement"),
    ("gpui_apply_import", "Appliquer l’import"),
    ("gpui_import_complete", "Import terminé"),
    ("gpui_no_preview", "Aucun aperçu d’import"),
    (
        "gpui_no_preview_desc",
        "Choisissez un fichier d’export ou un dossier Tauri ci-dessus pour prévisualiser l’import.",
    ),
    (
        "gpui_retry_hint",
        "« Réessayer les éléments ignorés » relit la même source après avoir corrigé les chemins ou dossiers manquants.",
    ),
    ("gpui_retry_skipped", "Réessayer les éléments ignorés"),
    ("gpui_importing_game", "Importation de la partie…"),
    ("gpui_imported_link", "Lien de partie importé."),
    ("gpui_files_title", "Fichiers"),
    ("gpui_files_no_selection", "Aucun fichier sélectionné"),
    ("gpui_files_no_games", "Aucune partie dans ce fichier"),
    ("gpui_files_no_moves", "Aucun coup"),
    ("gpui_files_file_type", "Type de fichier"),
    ("gpui_files_game", "Partie"),
    ("gpui_files_repertoire", "Répertoire"),
    ("gpui_files_tournament", "Tournoi"),
    ("gpui_files_puzzle", "Puzzle"),
    ("gpui_files_other", "Autre"),
    (
        "gpui_files_delete_question",
        "Êtes-vous sûr de vouloir supprimer {fileName} ?",
    ),
    (
        "gpui_files_delete_search",
        "Choisir le dossier de documents",
    ),
    (
        "gpui_files_empty_hint",
        "Créez un fichier ou un dossier pour commencer",
    ),
    (
        "gpui_files_open_folder_failed",
        "Impossible d’ouvrir le dossier",
    ),
    (
        "gpui_files_delete_file_warning",
        "Cela supprime définitivement le PGN et ses métadonnées .info. Cette action est irréversible.",
    ),
    (
        "gpui_files_delete_dir_warning",
        "Cela supprime définitivement le dossier et tout son contenu. Cette action est irréversible.",
    ),
    ("gpui_files_items", "{count} éléments"),
    ("gpui_files_game_one", "1 partie"),
    ("gpui_files_game_many", "{count} parties"),
    ("gpui_files_exists", "Le fichier existe déjà"),
    ("gpui_files_not_found", "Fichier introuvable"),
    ("gpui_files_invalid_name", "Nom de fichier invalide"),
    ("gpui_files_not_regular", "Fichier non ordinaire"),
    ("gpui_practice_again", "Très difficile"),
    ("gpui_practice_hard", "Difficile"),
    ("gpui_practice_good", "Moyen"),
    ("gpui_practice_easy", "Facile"),
    ("gpui_practice_due", "À faire"),
    ("gpui_practice_practiced", "Pratiquées"),
    ("gpui_practice_unseen", "Jamais vues"),
    ("gpui_practice_correct", "Correct"),
    ("gpui_practice_progress", "Progression"),
    ("gpui_practice_deck_synced", "Paquet synchronisé"),
    (
        "gpui_practice_sync_added",
        "{{number}} nouvelles positions ajoutées",
    ),
    (
        "gpui_practice_sync_removed",
        "{{number}} positions supprimées",
    ),
    (
        "gpui_practice_reset_title",
        "Réinitialiser les données d’ouverture",
    ),
    (
        "gpui_practice_reset_desc",
        "Voulez-vous vraiment réinitialiser les données d’ouverture pour \"{name}\" ? Toute la progression d’apprentissage sera perdue.",
    ),
    (
        "gpui_practice_how_difficult",
        "Quelle a été la difficulté ?",
    ),
    (
        "gpui_practice_keyboard_hint",
        "Appuyez sur 1 à 4 pour noter rapidement",
    ),
    (
        "gpui_practice_make_move",
        "Jouez votre coup sur l’échiquier...",
    ),
    ("gpui_practice_correct_move", "Le coup correct était {move}"),
    (
        "gpui_practice_practiced_all",
        "Vous avez pratiqué toutes les positions.",
    ),
    ("gpui_practice_next_review", "La prochaine révision est le"),
    (
        "gpui_practice_no_positions",
        "Aucune position à entraîner. Ajoutez des coups à votre répertoire dans l’onglet Créer.",
    ),
    (
        "gpui_practice_off_position",
        "Vous vous êtes éloigné de la position d’entraînement.",
    ),
    (
        "gpui_practice_no_positions_yet",
        "Vous n’avez encore ajouté aucune position à entraîner.",
    ),
    ("gpui_practice_no_logs", "Aucun historique pour l’instant"),
    ("gpui_practice_settings", "Paramètres d’entraînement"),
    (
        "gpui_practice_auto_difficulty",
        "Choisir automatiquement la difficulté",
    ),
    ("gpui_practice_repertoire_depth", "Profondeur du répertoire"),
    (
        "gpui_practice_repertoire_depth_desc",
        "Nombre minimal de parties pour qu’un coup soit jugé pertinent",
    ),
    ("gpui_practice_side", "Côté d’entraînement :"),
    ("gpui_practice_total_moves", "Total des coups"),
    ("gpui_practice_leaf_nodes", "Feuilles"),
    ("gpui_practice_max_depth", "Profondeur maximale"),
    ("gpui_practice_start_path", "Chemin du coup de départ :"),
    (
        "gpui_practice_build_hint",
        "Jouez quelques coups puis marquez le début lorsque vous atteignez la position de départ de l’ouverture souhaitée.",
    ),
    (
        "gpui_practice_no_ref_db",
        "Sélectionnez une base de données de référence pour utiliser la vue Créer.",
    ),
    (
        "gpui_practice_ref_db",
        "Base de données de référence sélectionnée",
    ),
    ("gpui_practice_position_moves", "Coups à cette position"),
    (
        "gpui_practice_no_moves",
        "Aucun coup trouvé dans la base de référence pour cette position.",
    ),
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
    if let Some(translated) = ec_i18n::lookup_key(locale, key) {
        return translated;
    }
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
        assert_eq!(LANGUAGES.len(), 16);
        assert_eq!(LANGUAGES[0].0, "en");
        assert!(LANGUAGES.iter().any(|(code, _)| *code == "de"));
        assert!(LANGUAGES.iter().any(|(code, _)| *code == "fr"));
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
        // Unknown locales fall back to English for GPUI-only keys; supported
        // React locales use their catalog.
        assert_eq!(tr("ja", "toolbar.settings"), "Settings");
        assert_eq!(tr("", "report.title"), "Game report");
        assert_eq!(tr("de", "missing.key"), "missing.key");
        assert_eq!(tr("xx", "missing.key"), "missing.key");
        assert_eq!(tr("es-ES", "SideBar.Settings"), "Configuración");
        assert_eq!(tr("de", "SideBar.Settings"), "Einstellungen");
        assert_eq!(tr("zh-CN", "SideBar.Settings"), "设置");
        assert_eq!(tr("ja-JP", "SideBar.Settings"), "Settings");
    }

    #[test]
    fn translates_english_sources_through_the_shared_catalogs() {
        activate("es-ES");
        assert_eq!(text("Settings"), "Configuración");
        assert_eq!(
            text("Customize the analysis board and game controls"),
            "Personalizar el tablero de análisis y los controles de la partida"
        );
        activate("de-DE");
        assert_eq!(text("Settings"), "Einstellungen");
        // GPUI-only fallback pairs still work for German/French.
        assert_eq!(text("Application menu"), "Anwendungsmenü");
        assert_eq!(
            text("Comments can't contain }"),
            "Kommentare dürfen kein } enthalten"
        );
        activate("fr-FR");
        assert_eq!(text("Application menu"), "Menu de l’application");
        assert_eq!(
            text("Comments can't contain }"),
            "Les commentaires ne peuvent pas contenir de }"
        );
        activate("en");
        assert_eq!(text("Settings"), "Settings");
    }

    #[test]
    fn fallback_pairs_only_cover_gpui_strings_absent_from_english_catalog() {
        let mut sources = BTreeSet::new();
        let mut catalog_values = BTreeSet::new();
        for key in ec_i18n::english_keys() {
            if let Some(value) = ec_i18n::english_for_key(key) {
                catalog_values.insert(value);
            }
        }
        for &(en, de, fr) in fallback_pairs() {
            assert!(sources.insert(en), "duplicate fallback pair for {en:?}");
            assert!(
                !catalog_values.contains(en),
                "fallback pair {en:?} is shadowed by an en-US catalog entry"
            );
            assert!(!de.is_empty(), "empty German fallback for {en:?}");
            assert!(!fr.is_empty(), "empty French fallback for {en:?}");
        }
    }

    #[test]
    fn gpui_tables_localize_play_page_strings() {
        assert_eq!(tr("de", "play.minutes"), "Minuten");
        assert_eq!(tr("fr", "play.minutes"), "Minutes");
        assert_eq!(tr("de", "play.same_as_player1"), "Wie Spieler 1");
        assert_eq!(tr("fr", "play.same_as_player1"), "Identique au joueur 1");
        assert_eq!(
            tr("de", "play.start_hint"),
            "Starte eine Partie, um Züge und Uhren zu sehen."
        );
        assert_eq!(
            tr("fr", "play.start_hint"),
            "Lancez une partie pour voir les coups et les horloges."
        );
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

    #[test]
    fn stream_a_strings_are_localized_in_german_and_french() {
        activate("de-DE");
        assert_eq!(text("Game is over"), "Die Partie ist beendet");
        assert_eq!(text("Pause engine"), "Engine pausieren");
        assert_eq!(text("Go mode"), "Suchmodus");
        assert_eq!(text("Manage Engines"), "Engines verwalten");
        assert_eq!(text("Engine isn't enabled"), "Engine ist nicht aktiviert");
        assert_eq!(text("Tablebase"), "Endspieltabellen");
        assert_eq!(text("Loading..."), "Lade");
        assert_eq!(
            text("Not in cloud database"),
            "Nicht in der Cloud-Datenbank"
        );
        assert_eq!(text("Pin above notation"), "Über der Notation anheften");
        activate("fr-FR");
        assert_eq!(text("Game is over"), "La partie est terminée");
        assert_eq!(text("Engine selection"), "Sélection du moteur");
        assert_eq!(
            text("Check the opponent's threat"),
            "Vérifier la menace adverse"
        );
        assert_eq!(text("More glyphs"), "Plus de symboles");
        assert_eq!(text("Tablebase"), "Table de finales");
        assert_eq!(
            text("Not in cloud database"),
            "Absent de la base de données cloud"
        );
        assert_eq!(text("Unpin engine"), "Détacher le moteur");
        assert_eq!(text("Export PNG"), "Exporter en PNG");
        activate("de-DE");
        assert_eq!(
            text(
                "3D mode is unavailable: the bundled 3D board and piece assets have an unclear redistribution licence."
            ),
            "Der 3D-Modus ist nicht verfügbar: Die Weiterverbreitungslizenz der mitgelieferten 3D-Brett- und Figuren-Assets ist unklar."
        );
        activate("fr-FR");
        assert_eq!(
            text(
                "3D mode is unavailable: the bundled 3D board and piece assets have an unclear redistribution licence."
            ),
            "Le mode 3D n’est pas disponible : la licence de redistribution des ressources 3D de plateau et de pièces fournies n’est pas claire."
        );
        activate("en");
        assert_eq!(text("Game is over"), "Game is over");
    }
    #[test]
    fn tempozug_stable_identity_strings_are_localized_in_german_and_french() {
        activate("de-DE");
        assert_eq!(text("Welcome to Tempozug"), "Willkommen bei Tempozug");
        assert_eq!(text("About Tempozug"), "Über Tempozug");
        assert_eq!(text("Hide Tempozug"), "Tempozug ausblenden");
        assert_eq!(text("Quit Tempozug"), "Tempozug beenden");
        assert_eq!(
            text("No stable release has been published yet"),
            "Es wurde noch keine stabile Version veröffentlicht"
        );
        assert_eq!(
            text("Based on {name} by {author}"),
            "Basiert auf {name} von {author}"
        );
        activate("fr-FR");
        assert_eq!(text("Welcome to Tempozug"), "Bienvenue dans Tempozug");
        assert_eq!(text("About Tempozug"), "À propos de Tempozug");
        assert_eq!(
            text("No stable release has been published yet"),
            "Aucune version stable n’a encore été publiée"
        );
        assert_eq!(
            text("Based on {name} by {author}"),
            "Basé sur {name} par {author}"
        );
        activate("en");
        assert_eq!(text("Welcome to Tempozug"), "Welcome to Tempozug");
    }
}
