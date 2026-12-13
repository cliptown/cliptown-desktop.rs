use std::{path::Path, sync::Once};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params, types::Type,
};
use sha2::{Digest, Sha256};
use sqlite_vec::sqlite3_vec_init;
use uuid::Uuid;

use crate::{
    ClipInput, ClipKind, EmbeddingEngine, StoredClip, embedding::as_le_bytes,
    key_store::read_or_create_database_key,
};

const DEFAULT_HISTORY_LIMIT: usize = 500;
const MIN_HISTORY_LIMIT: usize = 1;
const MAX_HISTORY_LIMIT: usize = 100_000;
const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PREVIEW_ROWS: usize = 100;

static REGISTER_SQLITE_VEC: Once = Once::new();

pub struct HistoryStore<E = crate::HashEmbedding> {
    connection: Connection,
    embedding: E,
    // Drop the history connection before releasing the directory guard.
    _lifetime_lock: Option<Connection>,
}

/// Lightweight row projection; never materializes clipboard payloads.
#[derive(Clone, Debug, PartialEq)]
pub struct HistoryPreview {
    pub id: String,
    pub kind: String,
    pub title: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    pub clip: StoredClip,
    pub distance: f64,
}

impl HistoryStore<crate::HashEmbedding> {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_embedding(path, crate::HashEmbedding)
    }

    pub fn open_in_memory() -> Result<Self> {
        register_sqlite_vec();
        Self::open_connection(
            Connection::open_in_memory()?,
            None,
            crate::HashEmbedding,
            None,
        )
    }

    pub fn open_with_key(path: &Path, key: &[u8; 32]) -> Result<Self> {
        Self::open_with_key_and_embedding(path, key, crate::HashEmbedding)
    }
}

impl<E: EmbeddingEngine> HistoryStore<E> {
    pub fn open_with_embedding(path: &Path, embedding: E) -> Result<Self> {
        let guard = acquire_storage_lock(path)?;
        let key = read_or_create_database_key(path)?;
        register_sqlite_vec();
        Self::open_connection(Connection::open(path)?, Some(&key), embedding, Some(guard))
    }

    pub fn open_with_key_and_embedding(path: &Path, key: &[u8; 32], embedding: E) -> Result<Self> {
        let guard = acquire_storage_lock(path)?;
        register_sqlite_vec();
        Self::open_connection(Connection::open(path)?, Some(key), embedding, Some(guard))
    }

    fn open_connection(
        connection: Connection,
        key: Option<&[u8; 32]>,
        embedding: E,
        lifetime_lock: Option<Connection>,
    ) -> Result<Self> {
        if let Some(key) = key {
            let key_hex = hex::encode(key);
            connection.execute_batch(&format!("PRAGMA key = \"x'{key_hex}'\";"))?;
            let cipher_version: String = connection
                .query_row("PRAGMA cipher_version", [], |row| row.get(0))
                .context("SQLCipher is unavailable; refusing plaintext history")?;
            if cipher_version.trim().is_empty() {
                bail!("SQLCipher is unavailable; refusing plaintext history")
            }
        }
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA cache_size = -16384;
             PRAGMA trusted_schema = OFF;",
        )?;
        let mut store = Self {
            connection,
            embedding,
            _lifetime_lock: lifetime_lock,
        };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<()> {
        let transaction = self.connection.transaction()?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS settings (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS clips (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL CHECK (kind IN ('text', 'image', 'files')),
                 title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 512),
                 text_content TEXT,
                 html_content TEXT,
                 image_png BLOB,
                 file_uris_json TEXT NOT NULL DEFAULT '[]',
                 content_sha256 TEXT NOT NULL CHECK (length(content_sha256) = 64),
                 pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
                 created_at TEXT NOT NULL,
                 last_used_at TEXT NOT NULL,
                 CHECK (
                    (kind = 'text' AND text_content IS NOT NULL AND image_png IS NULL)
                    OR (kind = 'image' AND image_png IS NOT NULL AND text_content IS NULL)
                    OR (kind = 'files' AND image_png IS NULL AND text_content IS NULL)
                 )
             ) STRICT;
             CREATE INDEX IF NOT EXISTS clips_recency_idx
                 ON clips (pinned DESC, last_used_at DESC, id);
             CREATE INDEX IF NOT EXISTS clips_display_order_idx
                 ON clips (pinned DESC, created_at DESC, id);
             CREATE INDEX IF NOT EXISTS clips_content_hash_idx
                 ON clips (content_sha256, last_used_at DESC);
             CREATE TABLE IF NOT EXISTS clip_embeddings (
                 clip_id TEXT PRIMARY KEY REFERENCES clips(id) ON DELETE CASCADE,
                 model_id TEXT NOT NULL,
                 dimensions INTEGER NOT NULL CHECK (dimensions BETWEEN 1 AND 8192),
                 embedding BLOB NOT NULL,
                 created_at TEXT NOT NULL
             ) STRICT;
             CREATE VIRTUAL TABLE IF NOT EXISTS clips_fts USING fts5(
                 clip_id UNINDEXED,
                 title,
                 search_text,
                 tokenize = 'unicode61 remove_diacritics 2'
             );
             PRAGMA user_version = 1;",
        )?;
        transaction.execute(
            "INSERT INTO settings (key, value) VALUES ('history_limit', ?1)
             ON CONFLICT(key) DO NOTHING",
            [DEFAULT_HISTORY_LIMIT.to_string()],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn history_limit(&self) -> Result<usize> {
        let raw: String = self.connection.query_row(
            "SELECT value FROM settings WHERE key = 'history_limit'",
            [],
            |row| row.get(0),
        )?;
        parse_history_limit(&raw)
    }

    pub fn set_history_limit(&mut self, limit: usize) -> Result<()> {
        validate_history_limit(limit)?;
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "INSERT INTO settings (key, value) VALUES ('history_limit', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [limit.to_string()],
        )?;
        // Lowering a limit must not destroy existing history.
        transaction.commit()?;
        Ok(())
    }

    pub fn insert(&mut self, input: &ClipInput) -> Result<StoredClip> {
        validate_input(input)?;
        let now = Utc::now();
        let content_hash = content_hash(input);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(existing_id) = transaction
            .query_row(
                "SELECT id FROM clips WHERE content_sha256 = ?1 ORDER BY last_used_at DESC LIMIT 1",
                [&content_hash],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            transaction.execute(
                "UPDATE clips SET last_used_at = ?1 WHERE id = ?2",
                params![now.to_rfc3339(), existing_id],
            )?;
            let clip = load_one(&transaction, &existing_id)?;
            transaction.commit()?;
            return Ok(clip);
        }

        // No authenticated durable receipt exists in this store. Apply
        // admission backpressure inside the write transaction instead of
        // deleting unsynced history. Duplicate captures above remain allowed.
        let raw_limit: String = transaction.query_row(
            "SELECT value FROM settings WHERE key = 'history_limit'",
            [],
            |row| row.get(0),
        )?;
        let limit = i64::try_from(parse_history_limit(&raw_limit)?)?;
        let unpinned: i64 =
            transaction.query_row("SELECT count(*) FROM clips WHERE pinned = 0", [], |row| {
                row.get(0)
            })?;
        if unpinned >= limit {
            bail!("local history limit reached; existing clips preserved");
        }

        // Only new captures need title/search materialization and embedding work.
        let id = Uuid::new_v4();
        let title = input.title();
        let search_text = input.search_text();
        let (text, html, image, files) = match input {
            ClipInput::Text { text, html } => {
                (Some(text.as_str()), html.as_deref(), None, "[]".to_owned())
            }
            ClipInput::ImagePng { bytes } => (None, None, Some(bytes.as_slice()), "[]".to_owned()),
            ClipInput::Files { uris } => (None, None, None, serde_json::to_string(uris)?),
        };
        let vector = match input {
            ClipInput::Text { text, .. } if !text.trim().is_empty() => {
                Some(self.embedding.embed(text))
            }
            _ => None,
        };
        transaction.execute(
            "INSERT INTO clips (
                 id, kind, title, text_content, html_content, image_png,
                 file_uris_json, content_sha256, created_at, last_used_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                id.to_string(),
                input.kind().as_str(),
                title,
                text,
                html,
                image,
                files,
                content_hash,
                now.to_rfc3339(),
            ],
        )?;
        transaction.execute(
            "INSERT INTO clips_fts (clip_id, title, search_text) VALUES (?1, ?2, ?3)",
            params![id.to_string(), title, search_text],
        )?;
        if let Some(vector) = vector {
            transaction.execute(
                "INSERT INTO clip_embeddings (
                     clip_id, model_id, dimensions, embedding, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    id.to_string(),
                    self.embedding.model_id(),
                    i64::try_from(self.embedding.dimensions())?,
                    as_le_bytes(&vector),
                    now.to_rfc3339(),
                ],
            )?;
        }
        let clip = load_one(&transaction, &id.to_string())?;
        transaction.commit()?;
        Ok(clip)
    }

    /// Bounded metadata-only display order. Recopies update last-used metadata
    /// without moving rows. The separate full-history API retains recency order.
    /// Callers needing payloads must fetch them separately.
    pub fn list_previews(&self, limit: usize) -> Result<Vec<HistoryPreview>> {
        let mut statement = self.connection.prepare(
            "SELECT id, kind, title FROM clips
             ORDER BY pinned DESC, created_at DESC, id
             LIMIT ?1",
        )?;
        let rows = statement.query_map([i64::try_from(limit.min(MAX_PREVIEW_ROWS))?], |row| {
            Ok(HistoryPreview {
                id: row.get(0)?,
                kind: row.get(1)?,
                title: row.get(2)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn list(&self, limit: usize) -> Result<Vec<StoredClip>> {
        let limit = limit.clamp(1, MAX_HISTORY_LIMIT);
        let mut statement = self.connection.prepare(
            "SELECT id, kind, title, text_content, html_content, image_png,
                    file_uris_json, pinned, created_at, last_used_at
             FROM clips
             ORDER BY pinned DESC, last_used_at DESC, id
             LIMIT ?1",
        )?;
        let rows = statement.query_map([i64::try_from(limit)?], decode_clip)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn text_search(&self, query: &str, limit: usize) -> Result<Vec<StoredClip>> {
        let expression = fts_expression(query);
        if expression.is_empty() {
            return self.list(limit);
        }
        let mut statement = self.connection.prepare(
            "SELECT c.id, c.kind, c.title, c.text_content, c.html_content, c.image_png,
                    c.file_uris_json, c.pinned, c.created_at, c.last_used_at
             FROM clips_fts f
             JOIN clips c ON c.id = f.clip_id
             WHERE clips_fts MATCH ?1
             ORDER BY c.pinned DESC, bm25(clips_fts), c.last_used_at DESC
             LIMIT ?2",
        )?;
        let rows = statement.query_map(
            params![expression, i64::try_from(limit.clamp(1, 1000))?],
            decode_clip,
        )?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn vector_search(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>> {
        let vector = self.embedding.embed(query);
        if vector.iter().all(|value| value.abs() <= f32::EPSILON) {
            return Ok(Vec::new());
        }
        let mut statement = self.connection.prepare(
            "SELECT c.id, c.kind, c.title, c.text_content, c.html_content, c.image_png,
                    c.file_uris_json, c.pinned, c.created_at, c.last_used_at,
                    vec_distance_cosine(e.embedding, ?1) AS distance
             FROM clip_embeddings e
             JOIN clips c ON c.id = e.clip_id
             WHERE e.model_id = ?2 AND e.dimensions = ?3
             ORDER BY distance ASC, c.last_used_at DESC
             LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![
                as_le_bytes(&vector),
                self.embedding.model_id(),
                i64::try_from(self.embedding.dimensions())?,
                i64::try_from(limit.clamp(1, 1000))?,
            ],
            |row| {
                Ok(SearchHit {
                    clip: decode_clip(row)?,
                    distance: row.get(10)?,
                })
            },
        )?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn set_pinned(&mut self, id: Uuid, pinned: bool) -> Result<()> {
        let changed = self.connection.execute(
            "UPDATE clips SET pinned = ?1 WHERE id = ?2",
            params![i64::from(pinned), id.to_string()],
        )?;
        if changed != 1 {
            bail!("clip does not exist");
        }
        Ok(())
    }

    pub fn count(&self) -> Result<usize> {
        let value = self
            .connection
            .query_row("SELECT count(*) FROM clips", [], |row| row.get::<_, i64>(0))?;
        usize::try_from(value).context("history count is invalid")
    }

    pub fn embedding_count(&self) -> Result<usize> {
        let value =
            self.connection
                .query_row("SELECT count(*) FROM clip_embeddings", [], |row| {
                    row.get::<_, i64>(0)
                })?;
        usize::try_from(value).context("embedding count is invalid")
    }
}

fn register_sqlite_vec() {
    REGISTER_SQLITE_VEC.call_once(|| {
        // sqlite-vec's supported Rust registration API is an SQLite process-wide
        // C extension callback. This is the only unsafe operation permitted in
        // the crate and runs once before any connection executes application SQL.
        #[allow(unsafe_code, clippy::missing_transmute_annotations)]
        unsafe {
            rusqlite::ffi::sqlite3_auto_extension(Some(std::mem::transmute(
                sqlite3_vec_init as *const (),
            )))
        };
    });
}

// Shared candidate protocol with Flutter and cliptown-storage. A distinct
// canonical directory is a distinct lock domain; no database schema parity
// or protection against older clients is implied.
fn acquire_storage_lock(path: &Path) -> Result<Connection> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let sentinel = parent
        .canonicalize()?
        .join(".cliptown-storage-lock-v1.sqlite3");
    match std::fs::symlink_metadata(&sentinel) {
        Ok(metadata) if !metadata.is_file() => bail!("invalid storage lifetime lock file"),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let connection = Connection::open(sentinel)?;
    connection.busy_timeout(std::time::Duration::ZERO)?;
    let mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if mode != "delete" {
        bail!("storage lifetime lock requires delete journal mode");
    }
    connection.execute_batch("BEGIN EXCLUSIVE")?;
    Ok(connection)
}

fn validate_history_limit(limit: usize) -> Result<()> {
    if !(MIN_HISTORY_LIMIT..=MAX_HISTORY_LIMIT).contains(&limit) {
        bail!("history limit must be between {MIN_HISTORY_LIMIT} and {MAX_HISTORY_LIMIT}");
    }
    Ok(())
}

fn parse_history_limit(raw: &str) -> Result<usize> {
    let value = raw
        .parse::<usize>()
        .context("history limit is not numeric")?;
    validate_history_limit(value)?;
    Ok(value)
}

fn validate_input(input: &ClipInput) -> Result<()> {
    match input {
        ClipInput::Text { text, html } => {
            if text.trim().is_empty() {
                bail!("text clip may not be empty");
            }
            let bytes = text.len() + html.as_deref().map_or(0, str::len);
            if bytes > MAX_TEXT_BYTES {
                bail!("text clip exceeds the byte limit");
            }
        }
        ClipInput::ImagePng { bytes } => {
            if bytes.is_empty() || bytes.len() > MAX_IMAGE_BYTES {
                bail!("image clip is empty or exceeds the byte limit");
            }
            if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                bail!("image clip is not a PNG");
            }
        }
        ClipInput::Files { uris } => {
            if uris.is_empty() || uris.len() > 128 {
                bail!("file clip is empty or exceeds the file-count limit");
            }
            if uris
                .iter()
                .any(|uri| uri.len() > 4096 || uri.contains('\0'))
            {
                bail!("file clip contains an invalid URI");
            }
        }
    }
    Ok(())
}

fn content_hash(input: &ClipInput) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.kind().as_str().as_bytes());
    hasher.update([0]);
    match input {
        ClipInput::Text { text, html } => {
            hasher.update(text.as_bytes());
            hasher.update([0]);
            if let Some(html) = html {
                hasher.update(html.as_bytes());
            }
        }
        ClipInput::ImagePng { bytes } => hasher.update(bytes),
        ClipInput::Files { uris } => {
            for uri in uris {
                hasher.update(uri.as_bytes());
                hasher.update([0]);
            }
        }
    }
    hex::encode(hasher.finalize())
}

fn load_one(transaction: &Transaction<'_>, id: &str) -> Result<StoredClip> {
    transaction
        .query_row(
            "SELECT id, kind, title, text_content, html_content, image_png,
                    file_uris_json, pinned, created_at, last_used_at
             FROM clips WHERE id = ?1",
            [id],
            decode_clip,
        )
        .map_err(Into::into)
}

fn decode_clip(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredClip> {
    let id_raw = row.get::<_, String>(0)?;
    let kind_raw = row.get::<_, String>(1)?;
    let files_raw = row.get::<_, String>(6)?;
    let created_raw = row.get::<_, String>(8)?;
    let last_used_raw = row.get::<_, String>(9)?;
    Ok(StoredClip {
        id: Uuid::parse_str(&id_raw).map_err(|error| conversion_error(0, Type::Text, error))?,
        kind: ClipKind::parse(&kind_raw).ok_or_else(|| {
            conversion_error(
                1,
                Type::Text,
                std::io::Error::new(std::io::ErrorKind::InvalidData, "unknown clip kind"),
            )
        })?,
        title: row.get(2)?,
        text: row.get(3)?,
        html: row.get(4)?,
        image_png: row.get(5)?,
        file_uris: serde_json::from_str(&files_raw)
            .map_err(|error| conversion_error(6, Type::Text, error))?,
        pinned: row.get::<_, i64>(7)? == 1,
        created_at: DateTime::parse_from_rfc3339(&created_raw)
            .map_err(|error| conversion_error(8, Type::Text, error))?
            .with_timezone(&Utc),
        last_used_at: DateTime::parse_from_rfc3339(&last_used_raw)
            .map_err(|error| conversion_error(9, Type::Text, error))?
            .with_timezone(&Utc),
    })
}

fn conversion_error(
    column: usize,
    kind: Type,
    error: impl std::error::Error + Send + Sync + 'static,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(column, kind, Box::new(error))
}

fn fts_expression(query: &str) -> String {
    query
        .split_whitespace()
        .filter(|token| !token.is_empty())
        .map(|token| format!("\"{}\"", token.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" AND ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE_PIXEL_PNG: &[u8] = &[
        137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6,
        0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 13, 73, 68, 65, 84, 8, 215, 99, 248, 207, 192, 240, 31,
        0, 5, 0, 1, 255, 137, 153, 61, 29, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
    ];

    #[test]
    fn stores_and_searches_text_image_and_files() -> Result<()> {
        let mut store = HistoryStore::open_in_memory()?;
        store.insert(&ClipInput::Text {
            text: "alpha skyline deployment".to_owned(),
            html: Some("<p>alpha skyline deployment</p>".to_owned()),
        })?;
        store.insert(&ClipInput::ImagePng {
            bytes: ONE_PIXEL_PNG.to_vec(),
        })?;
        store.insert(&ClipInput::Files {
            uris: vec!["file:///tmp/cliptown-contract.txt".to_owned()],
        })?;

        assert_eq!(store.count()?, 3);
        assert_eq!(store.embedding_count()?, 1);
        assert_eq!(store.text_search("skyline", 10)?.len(), 1);
        assert_eq!(store.text_search("contract", 10)?.len(), 1);
        assert_eq!(store.vector_search("skyline deployment", 10)?.len(), 1);
        Ok(())
    }

    #[test]
    fn preview_projection_is_bounded_and_omits_payloads() -> Result<()> {
        let mut store = HistoryStore::open_in_memory()?;
        for index in 0..105 {
            store.insert(&ClipInput::Text {
                text: format!("preview item {index}"),
                html: None,
            })?;
        }
        assert!(store.list_previews(0)?.is_empty());
        assert_eq!(store.list_previews(usize::MAX)?.len(), 100);
        let first = &store.list_previews(1)?[0];
        assert_eq!(first.kind, "text");
        assert_eq!(first.title, "preview item 104");
        assert_eq!(store.count()?, 105);
        Ok(())
    }

    #[test]
    fn recopy_preserves_display_order_and_does_not_reembed() -> Result<()> {
        struct CountingEmbedding(std::cell::Cell<usize>);

        impl EmbeddingEngine for CountingEmbedding {
            fn model_id(&self) -> &'static str {
                crate::HashEmbedding.model_id()
            }

            fn dimensions(&self) -> usize {
                crate::HashEmbedding.dimensions()
            }

            fn embed(&self, text: &str) -> Vec<f32> {
                self.0.set(self.0.get() + 1);
                crate::HashEmbedding.embed(text)
            }
        }

        register_sqlite_vec();
        let mut store = HistoryStore::open_connection(
            Connection::open_in_memory()?,
            None,
            CountingEmbedding(std::cell::Cell::new(0)),
            None,
        )?;
        let old_input = ClipInput::Text {
            text: "older clip".to_owned(),
            html: None,
        };
        let old = store.insert(&old_input)?;
        let recent = store.insert(&ClipInput::Text {
            text: "newer clip".to_owned(),
            html: None,
        })?;
        // Fixed timestamps remove timing and clock-resolution assumptions.
        for (id, timestamp) in [
            (old.id, "2000-01-01T00:00:00+00:00"),
            (recent.id, "2000-01-02T00:00:00+00:00"),
        ] {
            store.connection.execute(
                "UPDATE clips SET created_at = ?1, last_used_at = ?1 WHERE id = ?2",
                params![timestamp, id.to_string()],
            )?;
        }
        let before = store.list_previews(10)?;
        assert_eq!(before[0].id, recent.id.to_string());
        assert_eq!(before[1].id, old.id.to_string());
        assert_eq!(store.insert(&old_input)?.id, old.id);
        assert_eq!(store.list_previews(10)?, before);
        assert_eq!(store.list(10)?[0].id, old.id);
        assert_eq!(store.embedding.0.get(), 2);
        assert_eq!(store.count()?, 2);
        assert_eq!(store.embedding_count()?, 2);
        Ok(())
    }

    #[test]
    fn configurable_limit_preserves_existing_history_and_backpressures_new_clips() -> Result<()> {
        let mut store = HistoryStore::open_in_memory()?;
        let pinned = store.insert(&ClipInput::Text {
            text: "keep pinned".to_owned(),
            html: None,
        })?;
        store.set_pinned(pinned.id, true)?;
        for value in ["one", "two", "three"] {
            store.insert(&ClipInput::Text {
                text: value.to_owned(),
                html: None,
            })?;
        }
        store.set_history_limit(2)?;
        assert_eq!(store.count()?, 4);
        assert!(store.list(10)?.iter().any(|clip| clip.id == pinned.id));
        let before = store.list_previews(10)?;
        assert!(
            store
                .insert(&ClipInput::Text {
                    text: "new clip over limit".to_owned(),
                    html: None,
                })
                .is_err()
        );
        assert_eq!(store.list_previews(10)?, before);
        assert_eq!(store.count()?, 4);
        assert_eq!(store.embedding_count()?, 4);
        // An existing capture updates recency without adding another row.
        store.insert(&ClipInput::Text {
            text: "one".to_owned(),
            html: None,
        })?;
        assert_eq!(store.count()?, 4);
        store.set_history_limit(4)?;
        store.insert(&ClipInput::Text {
            text: "new clip after budget increase".to_owned(),
            html: None,
        })?;
        assert_eq!(store.count()?, 5);
        Ok(())
    }

    #[test]
    fn history_directory_excludes_second_owner_and_releases_on_drop() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.db");
        let key = [0x37_u8; 32];
        let first = HistoryStore::open_with_key(&path, &key)?;
        assert!(HistoryStore::open_with_key(&path, &key).is_err());
        assert!(HistoryStore::open_with_key(&directory.path().join("other.db"), &key).is_err());
        drop(first);
        assert!(HistoryStore::open_with_key(&path, &key).is_ok());
        Ok(())
    }

    #[test]
    fn disk_history_is_encrypted_and_wrong_keys_fail_closed() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("history.db");
        let key = [0x37_u8; 32];
        {
            let mut store = HistoryStore::open_with_key(&path, &key)?;
            store.insert(&ClipInput::Text {
                text: "private disk clipboard marker".to_owned(),
                html: None,
            })?;
        }

        let bytes = std::fs::read(&path)?;
        assert!(!bytes.starts_with(b"SQLite format 3\0"));
        assert!(
            !bytes
                .windows(b"private disk clipboard marker".len())
                .any(|window| window == b"private disk clipboard marker")
        );
        let wrong_key = [0x91_u8; 32];
        assert!(HistoryStore::open_with_key(&path, &wrong_key).is_err());
        Ok(())
    }

    #[test]
    fn duplicate_capture_updates_recency_without_growing_history() -> Result<()> {
        let mut store = HistoryStore::open_in_memory()?;
        let input = ClipInput::Text {
            text: "same item".to_owned(),
            html: None,
        };
        let first = store.insert(&input)?;
        let second = store.insert(&input)?;
        assert_eq!(first.id, second.id);
        assert_eq!(store.count()?, 1);
        Ok(())
    }

    #[test]
    fn malformed_and_unbounded_inputs_fail_closed() -> Result<()> {
        let mut store = HistoryStore::open_in_memory()?;
        assert!(store.set_history_limit(0).is_err());
        assert!(
            store
                .insert(&ClipInput::ImagePng {
                    bytes: b"not a png".to_vec(),
                })
                .is_err()
        );
        assert!(
            store
                .insert(&ClipInput::Text {
                    text: String::new(),
                    html: None,
                })
                .is_err()
        );
        Ok(())
    }
}
