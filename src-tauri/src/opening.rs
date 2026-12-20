use serde::{Deserialize, Serialize};
use specta::Type;

use crate::error::Error;

#[derive(Debug, Clone, Type, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutOpening {
    name: String,
    fen: String,
}

impl From<ec_db::OutOpening> for OutOpening {
    fn from(value: ec_db::OutOpening) -> Self {
        Self {
            name: value.name,
            fen: value.fen,
        }
    }
}

#[tauri::command]
#[specta::specta]
pub fn get_opening_from_fen(fen: &str) -> Result<String, Error> {
    Ok(ec_db::opening::get_opening_from_fen(fen)?)
}

#[tauri::command]
#[specta::specta]
pub fn get_opening_from_name(name: &str) -> Result<String, Error> {
    Ok(ec_db::opening::get_opening_from_name(name)?)
}

#[tauri::command]
#[specta::specta]
pub fn get_opening_from_fens(fens: Vec<String>) -> Result<String, Error> {
    Ok(ec_db::opening::get_opening_from_fens(fens)?)
}

#[tauri::command]
#[specta::specta]
pub async fn search_opening_name(query: String) -> Result<Vec<OutOpening>, Error> {
    Ok(ec_db::opening::search_opening_name(&query)?
        .into_iter()
        .map(Into::into)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_opening() {
        let opening =
            get_opening_from_fen("rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPPKPPP/RNBQ1BNR b kq - 1 2")
                .unwrap();
        assert_eq!(opening, "Bongcloud Attack");
    }

    #[tokio::test]
    async fn unknown_opening_maps_to_no_opening_found() {
        assert!(matches!(
            get_opening_from_name("Not A Real Opening"),
            Err(Error::NoOpeningFound)
        ));
        let matches = search_opening_name("bongcloud".into()).await.unwrap();
        assert!(matches
            .iter()
            .any(|opening| opening.name == "Bongcloud Attack"));
    }
}
