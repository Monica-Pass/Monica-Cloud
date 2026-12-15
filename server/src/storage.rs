//! Blob store for attachments and Send files. The bytes are client ciphertext; the server never
//! inspects them.
//!
//! Two backends, chosen by configuration: the local filesystem for a single server instance,
//! or any S3-compatible object store for deployments with several instances. Both write a blob
//! atomically, so a blob is either fully present or absent.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::body::Body;
use bytes::{BufMut, BytesMut};
use futures_util::StreamExt;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload, aws::AmazonS3Builder, path::Path as ObjectPath};
use tokio::{fs, io::AsyncWriteExt};
use tokio_util::io::ReaderStream;

use crate::{
    CONFIG,
    config::S3Config,
    err,
    error::{ApiResult, Error},
};

/// S3 multipart uploads reject parts smaller than 5 MiB, except for the last one.
const PART_BYTES: usize = 8 * 1024 * 1024;

pub fn new_blob_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn check_blob_id(blob_id: &str) -> ApiResult<()> {
    if blob_id.len() != 32 || !blob_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Internal(format!("invalid blob id {blob_id:?}")));
    }
    Ok(())
}

#[derive(Clone)]
pub enum Storage {
    /// `blobs/<2 hex>/<id>` under `DATA_FOLDER`. Uploads are streamed to `tmp/`, fsynced and
    /// renamed into place.
    Local {
        blobs: PathBuf,
        tmp: PathBuf,
    },
    /// Objects at `<prefix>/<2 hex>/<id>` in an S3-compatible bucket, written through a
    /// multipart upload that is only completed when every declared byte arrived.
    S3 {
        store: Arc<dyn ObjectStore>,
        prefix: String,
    },
}

impl Storage {
    /// The backend selected by configuration: `S3_BUCKET` selects S3, anything else the local
    /// filesystem rooted at `blobs` (partial uploads go to `tmp`).
    pub fn new(blobs: PathBuf, tmp: PathBuf) -> std::io::Result<Self> {
        match &CONFIG.s3 {
            Some(config) => Self::s3(config).map_err(std::io::Error::other),
            None => {
                std::fs::create_dir_all(&blobs)?;
                std::fs::create_dir_all(&tmp)?;
                Ok(Self::Local {
                    blobs,
                    tmp,
                })
            }
        }
    }

    pub fn s3(config: &S3Config) -> Result<Self, object_store::Error> {
        // Honour the standard AWS credential provider chain (including workload identity and
        // instance roles). Explicit S3_* credentials override it when both are supplied.
        let mut builder =
            AmazonS3Builder::from_env().with_bucket_name(&config.bucket).with_allow_http(config.allow_http);
        match (config.access_key_id.is_empty(), config.secret_access_key.is_empty()) {
            (false, false) => {
                builder =
                    builder.with_access_key_id(&config.access_key_id).with_secret_access_key(&config.secret_access_key);
            }
            (true, true) => {}
            _ => {
                return Err(object_store::Error::Generic {
                    store: "S3",
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY must be supplied together",
                    )
                    .into(),
                });
            }
        }
        if let Some(endpoint) = &config.endpoint {
            // MinIO, R2 and S3-compatible endpoints usually require bucket names in the path,
            // not as DNS labels (which also avoids wildcard-DNS assumptions for private hosts).
            builder = builder.with_endpoint(endpoint).with_virtual_hosted_style_request(false);
        }
        if let Some(region) = &config.region {
            builder = builder.with_region(region);
        }
        let store = builder.build()?;
        Ok(Self::S3 {
            store: Arc::new(store),
            prefix: config.prefix.clone(),
        })
    }

    /// Stream `body` into the blob `blob_id`. The body must be exactly `expected` bytes.
    pub async fn store(&self, blob_id: &str, body: Body, expected: i64) -> ApiResult<()> {
        match self {
            Storage::Local {
                blobs,
                tmp,
            } => {
                let target = local_path(blobs, blob_id)?;
                let partial = tmp.join(new_blob_id());
                let result = store_local(&partial, &target, body, expected).await;
                if result.is_err() {
                    let _ = fs::remove_file(&partial).await;
                }
                result
            }
            Storage::S3 {
                store,
                prefix,
            } => store_s3(store.as_ref(), &object_path(prefix, blob_id)?, body, expected).await,
        }
    }

    /// Open a blob for streaming. Returns the body and its length.
    pub async fn open(&self, blob_id: &str) -> ApiResult<(Body, u64)> {
        match self {
            Storage::Local {
                blobs,
                ..
            } => {
                let path = local_path(blobs, blob_id)?;
                let file = match fs::File::open(&path).await {
                    Ok(file) => file,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => err!(NotFound, "file content is missing"),
                    Err(e) => return Err(e.into()),
                };
                let len = file.metadata().await?.len();
                Ok((Body::from_stream(ReaderStream::new(file)), len))
            }
            Storage::S3 {
                store,
                prefix,
            } => {
                let result = store.get(&object_path(prefix, blob_id)?).await.map_err(s3_error)?;
                let len = result.meta.size;
                Ok((Body::from_stream(result.into_stream()), len))
            }
        }
    }

    pub async fn delete(&self, blob_id: &str) {
        if let Err(e) = self.remove(blob_id).await {
            tracing::warn!("could not delete blob {blob_id}: {e}");
        }
    }

    async fn remove(&self, blob_id: &str) -> ApiResult<()> {
        match self {
            Storage::Local {
                blobs,
                ..
            } => match fs::remove_file(local_path(blobs, blob_id)?).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            },
            Storage::S3 {
                store,
                prefix,
            } => match store.delete(&object_path(prefix, blob_id)?).await {
                Err(e) if !matches!(&e, object_store::Error::NotFound { .. }) => Err(s3_error(e)),
                _ => Ok(()),
            },
        }
    }

    pub async fn delete_many(&self, blob_ids: Vec<String>) {
        for blob_id in blob_ids {
            self.delete(&blob_id).await;
        }
    }

    /// Whether the store is usable; part of the readiness probe.
    pub async fn check(&self) -> std::io::Result<()> {
        match self {
            Storage::Local {
                blobs,
                ..
            } => fs::metadata(blobs).await.map(|_| ()),
            Storage::S3 {
                store,
                prefix,
            } => {
                let first: Option<Result<object_store::ObjectMeta, object_store::Error>> =
                    store.list(Some(&ObjectPath::from(prefix.as_str()))).next().await;
                match first {
                    Some(Err(e)) => Err(std::io::Error::other(e)),
                    _ => Ok(()),
                }
            }
        }
    }

    /// Delete blobs that no attachment or Send references any more (a crash between a database
    /// commit and the blob deletion leaves them behind). `known` lists every referenced blob id;
    /// blobs younger than `grace` are kept because an upload may still be in flight.
    pub async fn sweep(&self, known: &HashSet<String>, grace: Duration) -> std::io::Result<usize> {
        let mut removed = 0;
        match self {
            Storage::Local {
                blobs,
                ..
            } => {
                let mut shards = fs::read_dir(blobs).await?;
                while let Some(shard) = shards.next_entry().await? {
                    if !shard.file_type().await?.is_dir() {
                        continue;
                    }
                    let mut entries = fs::read_dir(shard.path()).await?;
                    while let Some(entry) = entries.next_entry().await? {
                        let id = entry.file_name().to_string_lossy().into_owned();
                        let modified = entry.metadata().await?.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                        if known.contains(&id) || modified.elapsed().unwrap_or_default() < grace {
                            continue;
                        }
                        if fs::remove_file(entry.path()).await.is_ok() {
                            removed += 1;
                        }
                    }
                }
            }
            Storage::S3 {
                store,
                prefix,
            } => {
                let mut objects = store.list(Some(&ObjectPath::from(prefix.as_str())));
                while let Some(object) = objects.next().await {
                    let object = object.map_err(std::io::Error::other)?;
                    let Some(id) = object.location.filename() else {
                        continue;
                    };
                    if known.contains(id) || !older_than(object.last_modified, grace) {
                        continue;
                    }
                    if store.delete(&object.location).await.is_ok() {
                        removed += 1;
                    }
                }
            }
        }
        Ok(removed)
    }

    /// Remove abandoned partial uploads (local filesystem only).
    pub async fn cleanup_tmp(&self, max_age: Duration) -> std::io::Result<usize> {
        let Storage::Local {
            tmp,
            ..
        } = self
        else {
            return Ok(0);
        };
        let mut removed = 0;
        let mut entries = fs::read_dir(tmp).await?;
        while let Some(entry) = entries.next_entry().await? {
            let modified = entry.metadata().await?.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            if modified.elapsed().unwrap_or_default() > max_age && fs::remove_file(entry.path()).await.is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn local_path(blobs: &Path, blob_id: &str) -> ApiResult<PathBuf> {
    check_blob_id(blob_id)?;
    Ok(blobs.join(&blob_id[..2]).join(blob_id))
}

fn object_path(prefix: &str, blob_id: &str) -> ApiResult<ObjectPath> {
    check_blob_id(blob_id)?;
    Ok(ObjectPath::from(format!("{prefix}/{}/{blob_id}", &blob_id[..2])))
}

fn older_than(last_modified: chrono::DateTime<chrono::Utc>, grace: Duration) -> bool {
    chrono::Duration::from_std(grace).is_ok_and(|grace| chrono::Utc::now() - last_modified > grace)
}

fn s3_error(error: object_store::Error) -> Error {
    match error {
        object_store::Error::NotFound {
            path,
            ..
        } => Error::NotFound(format!("file content is missing ({path})")),
        other => Error::Internal(format!("object storage: {other}")),
    }
}

async fn store_local(partial: &Path, target: &Path, body: Body, expected: i64) -> ApiResult<()> {
    let mut file = fs::File::create(partial).await?;
    let mut written: i64 = 0;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| Error::BadRequest(format!("upload interrupted: {e}")))?;
        written += chunk.len() as i64;
        if written > expected {
            err!(BadRequest, "upload is larger than the declared size");
        }
        file.write_all(&chunk).await?;
    }
    if written != expected {
        err!(BadRequest, format!("upload has {written} bytes but {expected} were declared"));
    }
    file.sync_all().await?;
    drop(file);

    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).await?;
    }
    fs::rename(partial, target).await?;
    Ok(())
}

async fn store_s3(store: &dyn ObjectStore, path: &ObjectPath, body: Body, expected: i64) -> ApiResult<()> {
    let mut upload = store.put_multipart(path).await.map_err(s3_error)?;
    let mut written: i64 = 0;
    let mut part = BytesMut::with_capacity(PART_BYTES);
    let mut stream = body.into_data_stream();
    let result: ApiResult<()> = async {
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| Error::BadRequest(format!("upload interrupted: {e}")))?;
            written += chunk.len() as i64;
            if written > expected {
                err!(BadRequest, "upload is larger than the declared size");
            }
            part.put(chunk);
            if part.len() >= PART_BYTES {
                upload.put_part(PutPayload::from_bytes(part.split().freeze())).await.map_err(s3_error)?;
            }
        }
        if written != expected {
            err!(BadRequest, format!("upload has {written} bytes but {expected} were declared"));
        }
        // Object stores reject empty parts; a size that is an exact multiple of the part size ends on a full part.
        if !part.is_empty() {
            upload.put_part(PutPayload::from_bytes(part.freeze())).await.map_err(s3_error)?;
        }
        upload.complete().await.map_err(s3_error)?;
        Ok(())
    }
    .await;
    if result.is_err() {
        // An abandoned multipart upload keeps its parts and bills for them.
        if let Err(e) = upload.abort().await {
            tracing::warn!("could not abort multipart upload: {e}");
        }
    }
    result
}
