//! Offline compaction of the node database, `<db_path>/nox.redb`.
//!
//! redb reuses pages freed by deletes and rewrites, so the file does not grow
//! while the live data stays flat. Compaction only returns free pages to the
//! filesystem after a large prune ([`compact_store`]).
//!
//! This release does not read sled. A `db_path` that still holds sled files
//! (rc.12 and earlier) or the marker of an unfinished sled compaction is
//! refused with the steps to take ([`ensure_no_sled_database`]).

use std::fs;
use std::path::{Path, PathBuf};

use nox_core::traits::InfrastructureError;

/// Present in `db_path` while a sled compaction swap (rc.12 and earlier) was
/// under way.
pub const COMPACTION_MARKER: &str = "NOX_COMPACTION_IN_PROGRESS";

#[derive(Debug, thiserror::Error)]
pub enum CompactionError {
    #[error("no nox.redb database found in {0}")]
    Missing(PathBuf),
    #[error(
        "cannot open the database at {path}; stop the node that uses it before compacting ({detail})"
    )]
    Open { path: PathBuf, detail: String },
    #[error("{context} at {path}: {source}")]
    Io {
        context: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("database {context}: {detail}")]
    Engine { context: String, detail: String },
    #[error(transparent)]
    Legacy(#[from] InfrastructureError),
}

fn engine_error(context: impl Into<String>, error: impl std::fmt::Display) -> CompactionError {
    CompactionError::Engine {
        context: context.into(),
        detail: error.to_string(),
    }
}

fn io_error(context: &'static str, path: &Path, source: std::io::Error) -> CompactionError {
    CompactionError::Io {
        context,
        path: path.to_path_buf(),
        source,
    }
}

fn file_size(path: &Path) -> Result<u64, CompactionError> {
    fs::metadata(path)
        .map(|metadata| metadata.len())
        .map_err(|error| io_error("stat", path, error))
}

/// True for the files and directories sled 0.34 owns in its directory.
pub(crate) fn is_sled_entry(name: &str) -> bool {
    matches!(name, "conf" | "db" | "blobs") || name.starts_with("snap.")
}

/// sled's files in `dir`, sorted. A missing directory has none.
pub(crate) fn sled_entries(dir: &Path) -> Result<Vec<String>, InfrastructureError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(InfrastructureError::Database(format!(
                "list database directory {}: {error}",
                dir.display()
            )))
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            InfrastructureError::Database(format!(
                "list database directory {}: {error}",
                dir.display()
            ))
        })?;
        if let Some(name) = entry.file_name().to_str() {
            if is_sled_entry(name) {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Refuses a `db_path` this release cannot read: sled files from rc.12 or
/// earlier, or an unfinished sled compaction. rc.13 and rc.14 import sled
/// databases into `nox.redb` and finish interrupted compactions; nothing here
/// moves or deletes a file.
pub fn ensure_no_sled_database(db_path: &Path) -> Result<(), InfrastructureError> {
    if db_path.join(COMPACTION_MARKER).exists() {
        return Err(InfrastructureError::Database(format!(
            "database at {} has an unfinished sled compaction ({COMPACTION_MARKER} present); \
             run `nox db compact` from rc.13 or rc.14 with the same db_path to finish it and \
             import the database, then start this release",
            db_path.display()
        )));
    }
    let sled_files = sled_entries(db_path)?;
    if sled_files.is_empty() {
        return Ok(());
    }
    let redb_present = db_path.join(crate::infra::storage::DATABASE_FILE).is_file();
    let next_step = if redb_present {
        "nox.redb is already there, so these are files left behind or restored after an \
         import: move them out of db_path (into a backup directory) if nox.redb holds the \
         current data, or move nox.redb out and start rc.13 or rc.14 once to import them \
         again"
    } else {
        "start rc.13 or rc.14 once with this db_path; it imports the sled database into \
         nox.redb and keeps the sled files in a backup directory"
    };
    Err(InfrastructureError::Database(format!(
        "database at {} holds sled files ({}) from rc.12 or earlier, which this release does \
         not read; {next_step}",
        db_path.display(),
        sled_files.join(", ")
    )))
}

fn open_store_file(db_path: &Path) -> Result<redb::Database, CompactionError> {
    ensure_no_sled_database(db_path)?;
    let file = db_path.join(crate::infra::storage::DATABASE_FILE);
    if !file.is_file() {
        return Err(CompactionError::Missing(db_path.to_path_buf()));
    }
    redb::Database::create(&file).map_err(|error| CompactionError::Open {
        path: file.clone(),
        detail: error.to_string(),
    })
}

fn store_records(db: &redb::Database) -> Result<(u64, usize), CompactionError> {
    use redb::{ReadableDatabase, ReadableTableMetadata};
    let transaction = db
        .begin_read()
        .map_err(|error| engine_error("begin read", error))?;
    let mut records = 0_u64;
    let tables = [
        crate::infra::storage::DEFAULT_TABLE,
        crate::infra::storage::OUTBOX_TABLE,
        crate::infra::storage::REPLAY_TABLE,
    ];
    for definition in tables {
        match transaction.open_table(definition) {
            Ok(table) => {
                records = records.saturating_add(
                    table
                        .len()
                        .map_err(|error| engine_error("table length", error))?,
                );
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(error) => return Err(engine_error("open table", error)),
        }
    }
    Ok((records, tables.len()))
}

/// Bytes the database could return to the filesystem by compacting.
pub fn fragmented_bytes(db: &redb::Database) -> Result<u64, CompactionError> {
    let transaction = db
        .begin_write()
        .map_err(|error| engine_error("begin stats transaction", error))?;
    let stats = transaction
        .stats()
        .map_err(|error| engine_error("read stats", error))?;
    transaction
        .abort()
        .map_err(|error| engine_error("end stats transaction", error))?;
    Ok(stats.fragmented_bytes())
}

/// What [`compact_store`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionReport {
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub records: u64,
    pub trees: usize,
}

/// Compacts `<db_path>/nox.redb` in place: free pages are returned to the
/// filesystem. Must run while no node uses `db_path`; the database lock makes
/// it fail otherwise.
pub fn compact_store(db_path: &Path) -> Result<CompactionReport, CompactionError> {
    let mut db = open_store_file(db_path)?;
    let file = db_path.join(crate::infra::storage::DATABASE_FILE);
    let bytes_before = file_size(&file)?;
    db.compact()
        .map_err(|error| engine_error("compact", error))?;
    let (records, trees) = store_records(&db)?;
    drop(db);
    Ok(CompactionReport {
        bytes_before,
        bytes_after: file_size(&file)?,
        records,
        trees,
    })
}

/// Runs [`compact_store`] when the database holds more than `threshold`
/// fragmented bytes. Returns `None` when it did not compact.
pub fn compact_store_if_fragmented(
    db_path: &Path,
    threshold: u64,
) -> Result<Option<CompactionReport>, CompactionError> {
    let file = db_path.join(crate::infra::storage::DATABASE_FILE);
    if !file.is_file() {
        return Ok(None);
    }
    let db = redb::Database::create(&file).map_err(|error| CompactionError::Open {
        path: file.clone(),
        detail: error.to_string(),
    })?;
    let fragmented = fragmented_bytes(&db)?;
    drop(db);
    if fragmented <= threshold {
        return Ok(None);
    }
    compact_store(db_path).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_database_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            compact_store(dir.path()),
            Err(CompactionError::Missing(_))
        ));
        assert!(matches!(
            compact_store(&dir.path().join("absent")),
            Err(CompactionError::Missing(_))
        ));
    }

    #[tokio::test]
    async fn store_compaction_returns_freed_pages() {
        use nox_core::traits::IStorageRepository;
        let dir = tempfile::tempdir().unwrap();
        {
            let store = crate::infra::storage::NodeStore::new(dir.path()).unwrap();
            for index in 0..400_u32 {
                store
                    .put(format!("tx:{index}").as_bytes(), &vec![index as u8; 40_000])
                    .await
                    .unwrap();
            }
            for index in 0..390_u32 {
                store
                    .delete(format!("tx:{index}").as_bytes())
                    .await
                    .unwrap();
            }
            store
                .put(b"nonce:local", &7_u64.to_le_bytes())
                .await
                .unwrap();
        }
        assert!(compact_store_if_fragmented(dir.path(), u64::MAX)
            .unwrap()
            .is_none());
        let report = compact_store_if_fragmented(dir.path(), 0).unwrap().unwrap();
        assert!(report.bytes_after < report.bytes_before, "{report:?}");
        assert_eq!(report.records, 11);
        let store = crate::infra::storage::NodeStore::new(dir.path()).unwrap();
        assert_eq!(store.scan(b"tx:").await.unwrap().len(), 10);
        assert_eq!(
            store.get(b"nonce:local").await.unwrap(),
            Some(7_u64.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn sled_files_are_refused_with_the_next_step() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("conf"), b"sled conf").unwrap();
        std::fs::write(dir.path().join("db"), b"sled db").unwrap();
        std::fs::write(dir.path().join("bloom.bin"), b"bloom").unwrap();
        let error = ensure_no_sled_database(dir.path()).unwrap_err().to_string();
        assert!(error.contains("conf, db"), "{error}");
        assert!(error.contains("start rc.13 or rc.14 once"), "{error}");
        assert!(matches!(
            compact_store(dir.path()),
            Err(CompactionError::Legacy(_))
        ));

        std::fs::write(dir.path().join(crate::infra::storage::DATABASE_FILE), b"").unwrap();
        let error = ensure_no_sled_database(dir.path()).unwrap_err().to_string();
        assert!(error.contains("nox.redb is already there"), "{error}");
        // Nothing was moved or deleted.
        for name in ["conf", "db", "bloom.bin"] {
            assert!(dir.path().join(name).exists(), "{name}");
        }
    }

    #[test]
    fn node_store_refuses_sled_files_without_creating_nox_redb() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("conf"), b"sled conf").unwrap();
        std::fs::write(dir.path().join("db"), b"sled db").unwrap();
        let error = match crate::infra::storage::NodeStore::new(dir.path()) {
            Ok(_) => panic!("a db_path with sled files and no nox.redb must be refused"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("start rc.13 or rc.14 once"), "{error}");
        assert!(!dir
            .path()
            .join(crate::infra::storage::DATABASE_FILE)
            .exists());
    }

    #[test]
    fn an_unfinished_sled_compaction_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(COMPACTION_MARKER), b"{}").unwrap();
        let error = ensure_no_sled_database(dir.path()).unwrap_err().to_string();
        assert!(error.contains("unfinished sled compaction"), "{error}");
        assert!(dir.path().join(COMPACTION_MARKER).exists());
    }

    #[test]
    fn a_redb_only_directory_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sled-backup-1794340892")).unwrap();
        std::fs::write(dir.path().join("sled-backup-1794340892").join("db"), b"x").unwrap();
        assert!(ensure_no_sled_database(dir.path()).is_ok());
        assert!(ensure_no_sled_database(&dir.path().join("absent")).is_ok());
    }
}
