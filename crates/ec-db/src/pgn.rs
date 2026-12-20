//! PGN file indexing helpers ported from `src-tauri/src/pgn.rs`: game
//! counting, range reads, in-place replacement and deletion, keyed by the
//! caller-owned [`PgnService`] instead of Tauri's `AppState`.

use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    sync::Arc,
};

use dashmap::DashMap;

use crate::error::DbError;

const GAME_OFFSET_FREQ: usize = 100;

fn join_error(error: tokio::task::JoinError) -> DbError {
    std::io::Error::other(format!("PGN task failed: {error}")).into()
}

#[derive(Clone, Debug, Default)]
pub struct PgnService {
    offsets: Arc<DashMap<String, Vec<u64>>>,
}

impl PgnService {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn count_pgn_games(&self, file: PathBuf) -> Result<i32, DbError> {
        let offsets = self.offsets.clone();
        tokio::task::spawn_blocking(move || count_pgn_games_inner(file, &offsets))
            .await
            .map_err(join_error)?
    }

    pub async fn read_games(
        &self,
        file: PathBuf,
        start: i32,
        end: i32,
    ) -> Result<Vec<String>, DbError> {
        let offsets = self.offsets.clone();
        tokio::task::spawn_blocking(move || read_games_inner(file, start, end, &offsets))
            .await
            .map_err(join_error)?
    }

    pub async fn delete_game(&self, file: PathBuf, n: i32) -> Result<(), DbError> {
        let offsets = self.offsets.clone();
        tokio::task::spawn_blocking(move || delete_game_inner(file, n, &offsets))
            .await
            .map_err(join_error)?
    }

    pub async fn write_game(&self, file_path: String, n: i32, pgn: String) -> Result<(), DbError> {
        tokio::task::spawn_blocking(move || write_game_inner(file_path, n, pgn))
            .await
            .map_err(join_error)?
    }
}

struct PgnParser {
    reader: BufReader<File>,
    line: String,
    game: String,
    start: u64,
}

impl PgnParser {
    fn new(file: File) -> Self {
        let mut reader = BufReader::new(file);
        let start = ignore_bom(&mut reader).unwrap_or(0);
        Self {
            reader,
            line: String::new(),
            game: String::new(),
            start,
        }
    }

    fn position(&mut self) -> io::Result<u64> {
        self.reader.stream_position()
    }

    fn offset_by_index(
        &mut self,
        n: usize,
        offsets: &DashMap<String, Vec<u64>>,
        file: &str,
    ) -> io::Result<()> {
        let offset_index = n / GAME_OFFSET_FREQ;
        let n_left = n % GAME_OFFSET_FREQ;
        let Some(pgn_offsets) = offsets.get(file) else {
            self.reader.seek(SeekFrom::Start(self.start))?;
            self.skip_games(n)?;
            return Ok(());
        };

        if offset_index == 0 || offset_index < pgn_offsets.len() {
            let offset = match offset_index {
                0 => self.start,
                _ => pgn_offsets[offset_index - 1],
            };

            self.reader.seek(SeekFrom::Start(offset))?;

            self.skip_games(n_left)?;
        } else {
            self.reader.seek(SeekFrom::Start(self.start))?;
            self.skip_games(n)?;
        }

        Ok(())
    }

    /// Skip n games, and return the number of bytes read
    fn skip_games(&mut self, n: usize) -> io::Result<usize> {
        let mut new_game = false;
        let mut skipped = 0;
        let mut count = 0;
        let mut in_comment = false;

        if n == 0 {
            return Ok(0);
        }

        let mut line = String::new();
        loop {
            let res = self.reader.read_line(&mut line);
            if res.is_err() {
                continue;
            }
            let bytes = res.unwrap();
            skipped += bytes;
            if bytes == 0 {
                break;
            }
            let is_header = !in_comment && line.starts_with('[');
            for c in line.chars() {
                match c {
                    '{' => in_comment = true,
                    '}' => in_comment = false,
                    _ => {}
                }
            }
            if is_header {
                if new_game {
                    count += 1;
                    if count == n {
                        self.reader.seek(SeekFrom::Current(-(bytes as i64)))?;
                        break;
                    }
                    new_game = false;
                }
            } else {
                new_game = true;
            }
            line.clear();
        }
        Ok(skipped)
    }

    fn read_game(&mut self) -> io::Result<String> {
        let mut new_game = false;
        let mut in_comment = false;
        self.game.clear();
        loop {
            let res = self.reader.read_line(&mut self.line);
            if res.is_err() {
                continue;
            }
            let bytes = res.unwrap();
            if bytes == 0 {
                break;
            }
            let is_header = !in_comment && self.line.starts_with('[');
            for c in self.line.chars() {
                match c {
                    '{' => in_comment = true,
                    '}' => in_comment = false,
                    _ => {}
                }
            }
            if is_header {
                if new_game {
                    break;
                }
            } else {
                new_game = true;
            }
            self.game.push_str(&self.line);
            self.line.clear();
        }
        Ok(self.game.clone())
    }
}

fn ignore_bom(reader: &mut BufReader<File>) -> io::Result<u64> {
    let mut bom = [0; 3];
    reader.read_exact(&mut bom)?;
    if bom != [0xEF, 0xBB, 0xBF] {
        reader.seek(SeekFrom::Start(0))?;
        return Ok(0);
    }
    Ok(3)
}

fn count_pgn_games_inner(
    file: PathBuf,
    offsets_map: &DashMap<String, Vec<u64>>,
) -> Result<i32, DbError> {
    let files_string = file.to_string_lossy().to_string();

    let file = File::open(&file)?;

    let mut parser = PgnParser::new(file.try_clone()?);

    let mut offsets = Vec::new();

    let mut count = 0;

    while let Ok(skipped) = parser.skip_games(1) {
        if skipped == 0 {
            break;
        }
        count += 1;
        if count % GAME_OFFSET_FREQ as i32 == 0 {
            let cur_pos = parser.position()?;
            offsets.push(cur_pos);
        }
    }

    offsets_map.insert(files_string, offsets);
    Ok(count)
}

fn read_games_inner(
    file: PathBuf,
    start: i32,
    end: i32,
    offsets: &DashMap<String, Vec<u64>>,
) -> Result<Vec<String>, DbError> {
    let file_r = File::open(&file)?;

    let mut parser = PgnParser::new(file_r.try_clone()?);

    parser.offset_by_index(start as usize, offsets, &file.to_string_lossy())?;

    let mut games: Vec<String> = Vec::with_capacity((end - start) as usize);

    for _ in start..=end {
        let game = parser.read_game()?;
        if game.is_empty() {
            break;
        }
        games.push(game);
    }
    Ok(games)
}

fn delete_game_inner(
    file: PathBuf,
    n: i32,
    offsets: &DashMap<String, Vec<u64>>,
) -> Result<(), DbError> {
    let file_r = File::open(&file)?;

    let mut parser = PgnParser::new(file_r.try_clone()?);

    parser.offset_by_index(n as usize, offsets, &file.to_string_lossy())?;

    let starting_bytes = parser.position()?;

    parser.skip_games(1)?;

    let mut file_w = OpenOptions::new().write(true).open(&file)?;

    file_w.seek(SeekFrom::Start(starting_bytes))?;

    write_to_end(&mut parser.reader, &mut file_w)?;
    Ok(())
}

fn write_to_end<R: Read>(reader: &mut R, writer: &mut File) -> io::Result<()> {
    io::copy(reader, writer)?;
    let end = writer.stream_position()?;
    writer.set_len(end)?;
    Ok(())
}

fn write_game_inner(file_path: String, n: i32, pgn: String) -> Result<(), DbError> {
    let file = PathBuf::from(file_path);
    let original = if file.exists() {
        std::fs::read(&file)?
    } else {
        Vec::new()
    };
    let updated = super::pgn_format::replace_game_in_bytes(&original, n as usize, &pgn)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))?;
    let mut file_w = if file.exists() {
        OpenOptions::new().write(true).open(&file)?
    } else {
        File::create(&file)?
    };
    file_w.seek(SeekFrom::Start(0))?;
    file_w.write_all(&updated)?;
    file_w.set_len(updated.len() as u64)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn count_read_write_and_delete_games_in_a_pgn_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("games.pgn");
        std::fs::write(
            &path,
            "[White \"A\"]\n\n1. e4 *\n\n[White \"B\"]\n\n1. d4 *\n\n[White \"C\"]\n\n1. c4 *\n\n",
        )
        .unwrap();
        let service = PgnService::new();
        assert_eq!(service.count_pgn_games(path.clone()).await.unwrap(), 3);
        let first = service.read_games(path.clone(), 0, 0).await.unwrap();
        assert_eq!(first.len(), 1);
        assert!(first[0].contains("White \"A\""));

        service
            .write_game(
                path.to_string_lossy().into_owned(),
                1,
                "[White \"Edited\"]\n\n1. e4 e5 *\n\n".to_string(),
            )
            .await
            .unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("Edited"));
        assert!(content.contains("White \"A\""));
        assert!(content.contains("White \"C\""));

        service.delete_game(path.clone(), 0).await.unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(!content.contains("White \"A\""));
        assert!(content.contains("Edited"));
        assert!(content.contains("White \"C\""));
    }

    #[tokio::test]
    async fn write_game_preserves_crlf_bom_and_latin1_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("legacy.pgn");
        let first =
            b"[Event \"M\xfcller\"]\r\n[White \"A\"]\r\n[Result \"*\"]\r\n\r\n1. e4 *\r\n\r\n"
                .to_vec();
        let second =
            b"[Event \"Two\"]\r\n[White \"B\"]\r\n[Result \"*\"]\r\n\r\n1. d4 d5 *\r\n".to_vec();
        let mut original = first.clone();
        original.extend_from_slice(&second);
        std::fs::write(&path, &original).unwrap();
        let service = PgnService::new();

        service
            .write_game(
                path.to_string_lossy().into_owned(),
                1,
                "[Event \"Two\"]\n[White \"B\"]\n\n1. d4 Nf6 {Müller} *\n\n".to_string(),
            )
            .await
            .unwrap();
        let updated = std::fs::read(&path).unwrap();
        assert_eq!(&updated[..first.len()], first.as_slice());
        assert_eq!(
            &updated[first.len()..],
            b"[Event \"Two\"]\r\n[White \"B\"]\r\n\r\n1. d4 Nf6 {M\xfcller} *\r\n".as_slice()
        );

        let error = service
            .write_game(
                path.to_string_lossy().into_owned(),
                1,
                "[Event \"Two\"]\n\n1. d4 {Ж} *".to_string(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Windows-1252"), "{error}");
        assert!(error.contains("Save As"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), updated);

        // UTF-8 BOM files keep the BOM when the first game is replaced.
        let bom_path = temp.path().join("bom.pgn");
        let mut bom = crate::pgn_format::UTF8_BOM.to_vec();
        bom.extend_from_slice(b"[Event \"One\"]\n\n1. e4 *\n\n[Event \"Two\"]\n\n1. d4 *\n");
        std::fs::write(&bom_path, &bom).unwrap();
        service
            .write_game(
                bom_path.to_string_lossy().into_owned(),
                0,
                "[Event \"New\"]\n\n1. Nf3 *".to_string(),
            )
            .await
            .unwrap();
        let updated = std::fs::read(&bom_path).unwrap();
        assert!(updated.starts_with(&crate::pgn_format::UTF8_BOM));
        assert!(updated.ends_with(b"[Event \"Two\"]\n\n1. d4 *\n"));
    }
}
