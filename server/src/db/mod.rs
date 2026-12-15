pub mod models;
pub mod schema;

#[cfg(feature = "postgres")]
use diesel::RunQueryDsl;
use diesel::{
    Connection,
    r2d2::{self, ConnectionManager},
};
#[cfg(feature = "sqlite")]
use diesel::{connection::SimpleConnection, r2d2::CustomizeConnection};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};

use crate::error::ApiResult;

/// The database backend is chosen at build time through cargo features, so each binary speaks
/// exactly one SQL dialect: `sqlite` (the default, for a single server instance) or `postgres`
/// (for deployments with several instances sharing one database).
#[cfg(feature = "sqlite")]
pub type Conn = diesel::SqliteConnection;
#[cfg(feature = "postgres")]
pub type Conn = diesel::PgConnection;

#[cfg(feature = "sqlite")]
const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/sqlite");
#[cfg(feature = "postgres")]
const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/postgresql");

/// Arbitrary key of the PostgreSQL advisory lock that serialises writers (see [`Db::write`]).
#[cfg(feature = "postgres")]
const WRITER_LOCK_ID: i64 = 0x4d4f_4e49_4341;

/// Arbitrary key of the PostgreSQL advisory lock that lets one replica at a time run migrations.
#[cfg(feature = "postgres")]
const MIGRATION_LOCK_ID: i64 = 0x4d4f_4e49_4342;

/// Name of the compiled-in backend, for the diagnostics endpoint.
pub const BACKEND: &str = if cfg!(feature = "postgres") {
    "postgres"
} else {
    "sqlite"
};

#[cfg(feature = "sqlite")]
#[derive(Debug)]
struct SqlitePragmas;

#[cfg(feature = "sqlite")]
impl CustomizeConnection<Conn, r2d2::Error> for SqlitePragmas {
    fn on_acquire(&self, conn: &mut Conn) -> Result<(), r2d2::Error> {
        // busy_timeout must come first so the remaining pragmas wait instead of failing.
        conn.batch_execute(
            "PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(r2d2::Error::QueryError)
    }
}

/// Connection pool handle. Diesel is synchronous, so every query runs on the
/// blocking thread pool, the same pattern vaultwarden uses.
#[derive(Clone)]
pub struct Db {
    pool: r2d2::Pool<ConnectionManager<Conn>>,
}

fn run_migrations(conn: &mut Conn) -> Result<(), String> {
    conn.run_pending_migrations(MIGRATIONS).map(|_| ()).map_err(|e| format!("migration failed: {e}"))
}

impl Db {
    pub fn connect(database_url: &str) -> Result<Self, String> {
        // Migrate on a dedicated connection before the pool opens connections concurrently.
        {
            use diesel::Connection;
            let backend = if cfg!(feature = "postgres") {
                "PostgreSQL"
            } else {
                "SQLite"
            };
            let mut conn = Conn::establish(database_url).map_err(|e| format!("cannot open {backend} database: {e}"))?;
            #[cfg(feature = "sqlite")]
            // WAL mode is persistent; switch once here.
            conn.batch_execute("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;")
                .map_err(|e| format!("cannot enable WAL: {e}"))?;
            // Replicas that start during a rollout queue up here, so a migration runs exactly once.
            #[cfg(feature = "postgres")]
            diesel::sql_query(format!("SELECT pg_advisory_lock({MIGRATION_LOCK_ID})"))
                .execute(&mut conn)
                .map_err(|e| format!("migration lock failed: {e}"))?;
            let migration_error = match run_migrations(&mut conn) {
                Ok(()) => None,
                Err(error) => Some(error),
            };
            #[cfg(feature = "postgres")]
            diesel::sql_query(format!("SELECT pg_advisory_unlock({MIGRATION_LOCK_ID})"))
                .execute(&mut conn)
                .map_err(|e| format!("migration unlock failed: {e}"))?;
            if let Some(error) = migration_error {
                return Err(error);
            }
        }

        let manager = ConnectionManager::<Conn>::new(database_url);
        let builder = r2d2::Pool::builder().max_size(10);
        #[cfg(feature = "sqlite")]
        let builder = builder.connection_customizer(Box::new(SqlitePragmas));
        let pool = builder.build(manager).map_err(|e| format!("cannot open database pool: {e}"))?;
        Ok(Self {
            pool,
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

    /// Run `f` in a transaction that is the only writer at a time, so handlers may read a row and
    /// update it without another request changing it in between; revisions, quotas and access
    /// counters all rely on this. SQLite takes the write lock up front (`BEGIN IMMEDIATE`);
    /// PostgreSQL holds a transaction-scoped advisory lock shared by every instance.
    pub async fn write<T, F>(&self, f: F) -> ApiResult<T>
    where
        F: FnOnce(&mut Conn) -> ApiResult<T> + Send + 'static,
        T: Send + 'static,
    {
        #[cfg(feature = "sqlite")]
        let run = move |conn: &mut Conn| conn.immediate_transaction::<T, crate::error::Error, _>(f);
        #[cfg(feature = "postgres")]
        let run = move |conn: &mut Conn| {
            conn.transaction::<T, crate::error::Error, _>(|conn| {
                diesel::sql_query(format!("SELECT pg_advisory_xact_lock({WRITER_LOCK_ID})")).execute(conn)?;
                f(conn)
            })
        };
        self.run(run).await
    }

    /// Run `f` in a read transaction so it sees one consistent snapshot.
    pub async fn read<T, F>(&self, f: F) -> ApiResult<T>
    where
        F: FnOnce(&mut Conn) -> ApiResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.run(move |conn| conn.transaction::<T, crate::error::Error, _>(f)).await
    }

    /// (total, idle) connections of the pool, for `/metrics`.
    pub fn pool_stats(&self) -> (u32, u32) {
        let state = self.pool.state();
        (state.connections, state.idle_connections)
    }
}
