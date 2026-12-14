pub mod models;
pub mod schema;

use std::sync::Arc;

use diesel::{
    connection::SimpleConnection,
    r2d2::{self, ManageConnection},
};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};
use tokio::sync::Semaphore;

use crate::error::ApiResult;

/// Either supported database backend, chosen by the scheme of `DATABASE_URL`:
/// `postgres://` (or `postgresql://`) selects PostgreSQL, anything else is a SQLite file path.
#[derive(diesel::MultiConnection)]
pub enum Conn {
    Postgresql(diesel::PgConnection),
    Sqlite(diesel::SqliteConnection),
}

const SQLITE_MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/sqlite");
const POSTGRESQL_MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/postgresql");

/// Arbitrary key of the PostgreSQL advisory lock that serialises writers (see [`Db::write`]).
const WRITER_LOCK_ID: i64 = 0x4d4f_4e49_4341;

fn is_postgres(database_url: &str) -> bool {
    database_url.starts_with("postgres://") || database_url.starts_with("postgresql://")
}

fn establish(database_url: &str) -> Result<Conn, diesel::ConnectionError> {
    if is_postgres(database_url) {
        diesel::PgConnection::establish(database_url).map(Conn::Postgresql)
    } else {
        diesel::SqliteConnection::establish(database_url).map(Conn::Sqlite)
    }
}

/// Opens connections and applies the per-connection SQLite pragmas.
struct Manager {
    database_url: String,
}

impl ManageConnection for Manager {
    type Connection = Conn;
    type Error = r2d2::Error;

    fn connect(&self) -> Result<Conn, r2d2::Error> {
        let mut conn = establish(&self.database_url).map_err(r2d2::Error::ConnectionError)?;
        if let Conn::Sqlite(sqlite) = &mut conn {
            // busy_timeout must come first so the remaining pragmas wait instead of failing.
            sqlite
                .batch_execute("PRAGMA busy_timeout = 5000; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;")
                .map_err(r2d2::Error::QueryError)?;
        }
        Ok(conn)
    }

    fn is_valid(&self, conn: &mut Conn) -> Result<(), r2d2::Error> {
        conn.ping().map_err(r2d2::Error::QueryError)
    }

    fn has_broken(&self, _conn: &mut Conn) -> bool {
        false
    }
}

/// Connection pool handle. Diesel is synchronous, so every query runs on the
/// blocking thread pool, the same pattern vaultwarden uses.
#[derive(Clone)]
pub struct Db {
    pool: r2d2::Pool<Manager>,
    /// SQLite allows a single writer. Serialising this process's writers up front keeps a read
    /// transaction from failing when it upgrades to a write (SQLITE_BUSY_SNAPSHOT). `None` on
    /// PostgreSQL, where [`Db::write`] takes a database-level lock instead.
    sqlite_writers: Option<Arc<Semaphore>>,
}

impl Db {
    /// Whether `database_url` selects PostgreSQL.
    pub fn is_postgres(database_url: &str) -> bool {
        is_postgres(database_url)
    }

    pub fn connect(database_url: &str) -> Result<Self, String> {
        // Migrate on a dedicated connection before the pool opens connections concurrently.
        {
            let mut conn = establish(database_url).map_err(|e| format!("cannot open database {database_url}: {e}"))?;
            match &mut conn {
                // WAL mode is persistent; switch once here.
                Conn::Sqlite(sqlite) => {
                    sqlite
                        .batch_execute("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;")
                        .map_err(|e| format!("cannot enable WAL: {e}"))?;
                    sqlite.run_pending_migrations(SQLITE_MIGRATIONS).map_err(|e| format!("migration failed: {e}"))?;
                }
                Conn::Postgresql(postgres) => postgres
                    .run_pending_migrations(POSTGRESQL_MIGRATIONS)
                    .map_err(|e| format!("migration failed: {e}"))?,
            }
        }

        let pool = r2d2::Pool::builder()
            .max_size(10)
            .build(Manager {
                database_url: database_url.to_string(),
            })
            .map_err(|e| format!("cannot open database {database_url}: {e}"))?;
        Ok(Self {
            pool,
            sqlite_writers: (!is_postgres(database_url)).then(|| Arc::new(Semaphore::new(1))),
        })
    }

    /// Run `f` with a pooled connection on the blocking pool.
    pub async fn run<T, F>(&self, f: F) -> ApiResult<T>
    where
        F: FnOnce(&mut Conn) -> ApiResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = pool.get()?;
            f(&mut conn)
        })
        .await?
    }

    /// Run `f` inside a transaction that is the only writer at a time, so handlers may read a
    /// row and update it without another request changing it in between (revisions, quotas,
    /// access counters all rely on this). SQLite: writers of this process queue on a semaphore
    /// and the database defers other processes. PostgreSQL: a transaction-scoped advisory lock
    /// serialises every writer of the deployment.
    pub async fn write<T, F>(&self, f: F) -> ApiResult<T>
    where
        F: FnOnce(&mut Conn) -> ApiResult<T> + Send + 'static,
        T: Send + 'static,
    {
        // The permit is held until `f` has finished; dropping it releases the next writer.
        let _permit = match &self.sqlite_writers {
            Some(writers) => Some(writers.acquire().await.expect("writer semaphore closed")),
            None => None,
        };
        self.run(move |conn| {
            conn.transaction(|conn| {
                if let Conn::Postgresql(postgres) = conn {
                    diesel::sql_query(format!("SELECT pg_advisory_xact_lock({WRITER_LOCK_ID})")).execute(postgres)?;
                }
                f(conn)
            })
        })
        .await
    }

    /// Run `f` in a read transaction so it sees one consistent snapshot.
    pub async fn read<T, F>(&self, f: F) -> ApiResult<T>
    where
        F: FnOnce(&mut Conn) -> ApiResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.run(move |conn| conn.transaction(f)).await
    }

    /// (total, idle) connections of the pool, for `/metrics`.
    pub fn pool_stats(&self) -> (u32, u32) {
        let state = self.pool.state();
        (state.connections, state.idle_connections)
    }
}
