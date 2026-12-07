//! reMarkable cloud sync v3 — direct native-bundle upload.
//!
//! This is the protocol every reMarkable device speaks to
//! `internal.cloud.remarkable.com`. It's free with any reMarkable account
//! — Connect is a separate paid tier that adds storage and templates, but
//! the core sync API is open to everyone. Uploading a notebook this way
//! ships the real binary `.rm` files we built in Phase 1-3 directly, with
//! no SSH, no USB cable, and no cloud-side EPUB conversion.
//!
//! ## Protocol overview
//!
//! Files are stored as content-addressed blobs keyed by SHA-256. To add a
//! new document:
//!
//! 1. `PUT /sync/v3/files/<sha256>` for every file in the bundle.
//! 2. Build a *doc-index* blob: a text listing of `<file-hash>:0:<name>:0:<size>`
//!    lines, sorted by name. `PUT` it under its own hash.
//! 3. `GET /sync/v3/root` → `{ hash, generation }`. Fetch and parse the
//!    *root index* blob at `hash` — it's the same line format but lists
//!    every document.
//! 4. Replace-or-append our doc's entry, serialize, hash, `PUT` the new
//!    root blob.
//! 5. `PUT /sync/v3/root` with `{ hash, generation, broadcast: true }`.
//!    Server compares `generation` to its stored value; on a race it
//!    returns 412 and we retry from step 3.
//!
//! ## Schema versions
//!
//! Indexes carry their schema on the first line (`3` or `4`).
//! - v4 hashes are `sha256(blob_bytes)`.
//! - v3 hashes are `sha256(concat(binary_child_hashes))` sorted by id.
//! - v4 indexes include a `0:<label>:<count>:<totalSize>` totals row right
//!   after the schema line; v3 does not.
//!
//! We always honour the schema the server is currently using.

use base64::Engine;
use chrono::Utc;
use futures::stream::{self, StreamExt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::notebook::Bundle;

const SYNC_HOST: &str = "https://internal.cloud.remarkable.com";
const SIGNED_UPLOAD_HOST_SUFFIXES: &[&str] = &[".googleapis.com", ".amazonaws.com"];

fn root_url() -> String {
    format!("{SYNC_HOST}/sync/v3/root")
}

fn files_url(hash: &str) -> String {
    format!("{SYNC_HOST}/sync/v3/files/{hash}")
}

/// Index schema identifiers used by the cloud.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schema {
    V3,
    V4,
}

impl Schema {
    fn as_str(self) -> &'static str {
        match self {
            Schema::V3 => "3",
            Schema::V4 => "4",
        }
    }

    fn from_str(s: &str) -> Result<Self> {
        match s.trim() {
            "3" => Ok(Schema::V3),
            "4" => Ok(Schema::V4),
            other => Err(Error::InvalidResponse(format!(
                "unknown index schema {other:?}"
            ))),
        }
    }
}

/// One line of an index blob: a child hash plus the friendly name it's
/// stored under. For doc-indexes `id` is the filename
/// (e.g. `<doc>.metadata`); for the root index it's the docID (UUID).
#[derive(Debug, Clone)]
pub struct IndexEntry {
    pub hash: String,
    pub id: String,
    pub subfiles: u32,
    pub size: u64,
}

#[derive(Debug)]
pub struct RootState {
    pub schema: Schema,
    pub root_hash: String,
    pub generation: i64,
    pub entries: Vec<IndexEntry>,
}

/// Async client for the sync v3 endpoints.
pub struct SyncClient {
    http: reqwest::Client,
    token: String,
}

impl SyncClient {
    pub fn new(token: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .connect_timeout(std::time::Duration::from_secs(10))
            .user_agent(concat!("rr/", env!("CARGO_PKG_VERSION")))
            // The sync API doesn't 30x in practice, but keep manual redirect
            // handling so a GCS signed-URL bounce wouldn't carry our custom
            // `rm-*` headers along — those would confuse GCS.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(Error::Network)?;
        Ok(Self {
            http,
            token: token.into(),
        })
    }

    fn auth_headers(&self) -> Result<HeaderMap> {
        let mut h = HeaderMap::new();
        h.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", self.token))
                .map_err(|e| Error::Config(format!("bad bearer header: {e}")))?,
        );
        Ok(h)
    }

    /// `GET /sync/v3/root` and fetch the root index blob it points at.
    pub async fn load_root(&self) -> Result<RootState> {
        let url = root_url();
        tracing::debug!(method = "GET", url = %url, "sync_v3 load_root");
        let resp = self
            .http
            .get(&url)
            .headers(self.auth_headers()?)
            .send()
            .await
            .map_err(Error::Network)?;
        let status = resp.status();
        tracing::debug!(status = %status, "sync_v3 load_root response");
        let body = resp.bytes().await.map_err(Error::Network)?;
        if !status.is_success() {
            return Err(Error::Api {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        #[derive(Deserialize)]
        struct RootPointer {
            hash: String,
            generation: i64,
        }
        let p: RootPointer = serde_json::from_slice(&body)?;
        tracing::debug!(
            root_hash = %p.hash,
            generation = p.generation,
            "sync_v3 root pointer"
        );

        let index_body = self.get_blob(&p.hash, "root.docSchema").await?;
        let (schema, entries) = parse_index(&index_body)?;
        Ok(RootState {
            schema,
            root_hash: p.hash,
            generation: p.generation,
            entries,
        })
    }

    /// Enumerate every document/folder visible to this token by walking
    /// the root index and pulling each entry's `.metadata` blob.
    ///
    /// This is the listing path that works for **any** reMarkable account —
    /// the higher-level `/doc/v2/files` endpoint requires Connect-tier
    /// scopes, but `/sync/v3/*` is open to every paired device. We pay one
    /// `load_root` plus two GETs per document (the doc-index, then the
    /// `.metadata` blob inside it). Per-doc work is fanned out with a
    /// bounded concurrency so a 200-document library still completes in a
    /// few seconds without hammering the server.
    pub async fn list_documents(&self) -> Result<Vec<DocumentInfo>> {
        const FETCH_CONCURRENCY: usize = 16;

        let root = self.load_root().await?;
        let results = stream::iter(root.entries)
            .map(|entry| async move {
                let id = entry.id.clone();
                match self.fetch_document_info(&entry).await {
                    Ok(info) => Some(info),
                    Err(e) => {
                        tracing::warn!(doc = %id, error = %e, "skip doc: metadata fetch failed");
                        None
                    }
                }
            })
            .buffer_unordered(FETCH_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;

        let mut out: Vec<DocumentInfo> = results.into_iter().flatten().collect();
        // Folders first, then documents, alphabetised within each group.
        // This matches what `rr ls` users have grown used to and keeps
        // output deterministic for golden tests.
        out.sort_by(|a, b| {
            let ord = b.is_folder().cmp(&a.is_folder());
            if ord != std::cmp::Ordering::Equal {
                ord
            } else {
                a.visible_name
                    .to_lowercase()
                    .cmp(&b.visible_name.to_lowercase())
            }
        });
        Ok(out)
    }

    /// Fetch a document's raw page `.rm` files by document id — the same
    /// content the device itself synced, including any handwritten
    /// annotation strokes (the cloud's `getPdf`-equivalent for a *native*
    /// document, unlike a PDF import, only ever serves the raw unmarked
    /// upload — see the `rmapi-js` reference client, which docs its own
    /// `getPdf` as returning "the raw input pdf, not the rendered pdf with
    /// any markup". A native notebook's `.rm` pages don't have that
    /// distinction: on-device ink IS the page content, synced as-is, so
    /// this genuinely returns whatever Matthew last wrote).
    ///
    /// Returns `(cloud_name, bytes)` pairs, one per page, in reading order
    /// when the doc's `.content` file has a `pages` array to sort by
    /// (reMarkable rewrites `.content` with the real per-page uuids once a
    /// document has been opened/annotated on-device, even for a PDF import
    /// pushed with a single placeholder page — see `upload_pdf`'s doc
    /// comment). Falls back to doc-index order if `.content` is missing,
    /// unparseable, or its `pages` list doesn't cover every `.rm` entry —
    /// better a possibly-unordered result than a failed pull. `rr`'s own
    /// encoder never decodes stroke data, so use an external renderer
    /// (e.g. `rmc`, `pip install rmc`, `rmc -t pdf page.rm`) to turn these
    /// into something readable.
    pub async fn download_pages(&self, doc_id: &str) -> Result<Vec<(String, Vec<u8>)>> {
        Ok(self.download_pages_with_content(doc_id).await?.0)
    }

    /// Like [`download_pages`](Self::download_pages) but also returns the
    /// raw `.content` blob (when present), which carries the page list and,
    /// for PDF imports, each page's original PDF page (`redir`).
    pub async fn download_pages_with_content(
        &self,
        doc_id: &str,
    ) -> Result<(Vec<(String, Vec<u8>)>, Option<Vec<u8>>)> {
        let root = self.load_root().await?;
        let entry = root
            .entries
            .iter()
            .find(|e| e.id == doc_id)
            .ok_or_else(|| Error::InvalidResponse(format!("no document with id {doc_id}")))?;

        let doc_index_body = self
            .get_blob(&entry.hash, &format!("{doc_id}.docSchema"))
            .await?;
        let (_schema, doc_entries) = parse_index(&doc_index_body)?;

        let mut page_entries: Vec<&IndexEntry> = doc_entries
            .iter()
            .filter(|e| e.id.ends_with(".rm"))
            .collect();
        if page_entries.is_empty() {
            return Err(Error::InvalidResponse(format!(
                "doc {doc_id} has no .rm page files yet -- either a native notebook with no pages, or a PDF/EPUB import that hasn't been annotated on-device yet (annotating a PDF import creates per-page .rm files too, same as a notebook)"
            )));
        }

        let mut content_raw: Option<Vec<u8>> = None;
        if let Some(content_entry) = doc_entries.iter().find(|e| e.id.ends_with(".content")) {
            if let Ok(content_bytes) = self.get_blob(&content_entry.hash, &content_entry.id).await {
                let pages: Vec<String> = content_page_list(&content_bytes)
                    .into_iter()
                    .map(|p| p.uuid)
                    .collect();
                sort_rm_ids_by_content_pages(&mut page_entries, &pages);
                content_raw = Some(content_bytes);
            }
        }

        let mut out = Vec::with_capacity(page_entries.len());
        for e in page_entries {
            let bytes = self.get_blob(&e.hash, &e.id).await?;
            out.push((e.id.clone(), bytes));
        }
        Ok((out, content_raw))
    }

    /// Fetch a document's *original imported source file(s)* — the raw
    /// `.pdf` or `.epub` blob the document was created from, exactly as
    /// uploaded, independent of whether it has ever been annotated. This is
    /// the counterpart to [`download_pages`]: that returns the `.rm`
    /// annotation/ink layers, this returns the underlying document those
    /// layers sit on top of. Native notebooks (created by `rr push`) have no
    /// source file and yield an empty vec — the caller distinguishes an
    /// import from a native notebook by whether anything comes back.
    ///
    /// Returns `(cloud_name, bytes)` pairs, e.g. `("<uuid>.pdf", <bytes>)`.
    /// The name's extension is the authoritative source-format hint.
    pub async fn download_source_files(&self, doc_id: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let root = self.load_root().await?;
        let entry = root
            .entries
            .iter()
            .find(|e| e.id == doc_id)
            .ok_or_else(|| Error::InvalidResponse(format!("no document with id {doc_id}")))?;

        let doc_index_body = self
            .get_blob(&entry.hash, &format!("{doc_id}.docSchema"))
            .await?;
        let (_schema, doc_entries) = parse_index(&doc_index_body)?;

        let mut out = Vec::new();
        for e in doc_entries
            .iter()
            .filter(|e| e.id.ends_with(".pdf") || e.id.ends_with(".epub"))
        {
            let bytes = self.get_blob(&e.hash, &e.id).await?;
            out.push((e.id.clone(), bytes));
        }
        Ok(out)
    }

    /// For one root entry: GET its `.docSchema` index, find the entry whose
    /// `id` ends in `.metadata`, GET that blob, parse out visible name,
    /// type, and parent.
    async fn fetch_document_info(&self, entry: &IndexEntry) -> Result<DocumentInfo> {
        let doc_id = entry.id.clone();
        let doc_index_body = self
            .get_blob(&entry.hash, &format!("{doc_id}.docSchema"))
            .await?;
        let (_schema, doc_entries) = parse_index(&doc_index_body)?;

        let meta_entry = doc_entries
            .iter()
            .find(|e| e.id.ends_with(".metadata"))
            .ok_or_else(|| {
                Error::InvalidResponse(format!("doc {doc_id} has no .metadata entry"))
            })?;

        let meta_bytes = self.get_blob(&meta_entry.hash, &meta_entry.id).await?;
        let meta: DocMetaBlob = serde_json::from_slice(&meta_bytes)
            .map_err(|e| Error::InvalidResponse(format!("decode metadata for {doc_id}: {e}")))?;

        // The cloud stores soft-deletes with `deleted: true` but still keeps
        // them in the root index for a while. Surface them as a separate
        // field so callers can filter (we hide them in `rr ls`).
        Ok(DocumentInfo {
            id: doc_id,
            visible_name: meta.visible_name.unwrap_or_default(),
            doc_type: meta.type_field.unwrap_or_default(),
            parent: meta.parent.filter(|p| !p.is_empty()),
            deleted: meta.deleted.unwrap_or(false),
        })
    }

    /// Fetch a blob by its content hash.
    ///
    /// The server REQUIRES an `rm-filename` header on GETs to
    /// `/sync/v3/files/<hash>`, even though the blob is content-addressed
    /// and the name is just a routing hint. The 400 response when the
    /// header is missing says "unexpected 'rm-filename' http header" —
    /// confusingly, this is the API's way of saying it expected the
    /// header and didn't get it. Pass the friendly name the parent index
    /// stored this hash under (e.g. `root.docSchema`, `<docID>.docSchema`,
    /// `<docID>.metadata`).
    pub async fn get_blob(&self, hash: &str, rm_filename: &str) -> Result<Vec<u8>> {
        let url = files_url(hash);
        tracing::debug!(method = "GET", url = %url, rm_filename = rm_filename, "sync_v3 blob fetch");
        let mut headers = self.auth_headers()?;
        headers.insert(
            HeaderName::from_static("rm-filename"),
            HeaderValue::from_str(rm_filename)
                .map_err(|e| Error::Config(format!("bad rm-filename: {e}")))?,
        );
        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(Error::Network)?;
        let status = resp.status();
        tracing::debug!(status = %status, "sync_v3 blob fetch response");
        let body = resp.bytes().await.map_err(Error::Network)?;
        if !status.is_success() {
            return Err(Error::Api {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        Ok(body.to_vec())
    }

    /// `PUT /sync/v3/files/<hash>` — upload a single content-addressed
    /// blob. Carries the friendly filename, byte count, and a CRC32C hash
    /// in lowercase headers the server explicitly checks for.
    pub async fn put_blob(&self, hash: &str, data: &[u8], rm_filename: &str) -> Result<()> {
        let mut headers = self.auth_headers()?;
        // These three headers must be lowercase on the wire — the server
        // canonicalises lookups against the literal byte sequence. reqwest's
        // HeaderName::from_static stores lowercase by construction so we're
        // safe using it directly.
        headers.insert(
            HeaderName::from_static("rm-filename"),
            HeaderValue::from_str(rm_filename)
                .map_err(|e| Error::Config(format!("bad rm-filename: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("rm-filesize"),
            HeaderValue::from_str(&data.len().to_string())
                .map_err(|e| Error::Config(format!("bad rm-filesize: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("x-goog-hash"),
            HeaderValue::from_str(&format!("crc32c={}", crc32c_base64(data)))
                .map_err(|e| Error::Config(format!("bad x-goog-hash: {e}")))?,
        );

        let url = files_url(hash);
        tracing::debug!(
            method = "PUT",
            url = %url,
            rm_filename = rm_filename,
            rm_filesize = data.len(),
            "sync_v3 blob upload"
        );
        let resp = self
            .http
            .put(&url)
            .headers(headers)
            .body(data.to_vec())
            .send()
            .await
            .map_err(Error::Network)?;
        let status = resp.status();
        tracing::debug!(status = %status, "sync_v3 blob upload response");

        // 3xx — the sync server is handing us a signed URL (typically GCS).
        // PUT the bytes to that URL with only the headers it accepts.
        if status.is_redirection() {
            if let Some(location) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
            {
                tracing::debug!(redirect = %location, "following signed-URL redirect");
                return self.put_to_signed_url(&location, data).await;
            }
            let body = resp.bytes().await.map_err(Error::Network)?;
            return Err(Error::Api {
                status: status.as_u16(),
                body: format!(
                    "redirect without Location header: {}",
                    String::from_utf8_lossy(&body).trim()
                ),
            });
        }

        if status.is_success() {
            return Ok(());
        }
        let body = resp.bytes().await.map_err(Error::Network)?;
        Err(Error::Api {
            status: status.as_u16(),
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }

    /// Upload `data` to a server-supplied signed URL (GCS / S3 style).
    /// These URLs reject our `rm-*` headers, so we send only `x-goog-hash`
    /// for CRC32C verification when the URL is GCS.
    async fn put_to_signed_url(&self, url: &str, data: &[u8]) -> Result<()> {
        let url = validate_signed_upload_url(url)?;
        let mut req = self.http.put(url.clone()).body(data.to_vec());
        // GCS uses x-goog-hash and respects nothing else from our custom
        // header set. S3-style signed URLs (if reMarkable ever switches)
        // tolerate it being absent.
        if url
            .host_str()
            .is_some_and(|host| host.ends_with(".googleapis.com"))
        {
            req = req.header("x-goog-hash", format!("crc32c={}", crc32c_base64(data)));
        }
        let resp = req.send().await.map_err(Error::Network)?;
        let status = resp.status();
        tracing::debug!(status = %status, "signed-URL upload response");
        if status.is_success() {
            return Ok(());
        }
        let body = resp.bytes().await.map_err(Error::Network)?;
        Err(Error::Api {
            status: status.as_u16(),
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }

    /// `PUT /sync/v3/root` with the current generation. On 412 the caller
    /// is expected to re-fetch root and retry.
    pub async fn update_root(
        &self,
        new_hash: &str,
        current_generation: i64,
    ) -> Result<UpdateRootOutcome> {
        let mut headers = self.auth_headers()?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static("rm-filename"),
            HeaderValue::from_static("roothash"),
        );

        #[derive(Serialize)]
        struct RootUpdateReq<'a> {
            broadcast: bool,
            hash: &'a str,
            generation: i64,
        }
        let body = serde_json::to_vec(&RootUpdateReq {
            broadcast: true,
            hash: new_hash,
            generation: current_generation,
        })?;

        let resp = self
            .http
            .put(root_url())
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(Error::Network)?;
        let status = resp.status();
        if status == reqwest::StatusCode::PRECONDITION_FAILED {
            return Ok(UpdateRootOutcome::GenerationRace);
        }
        let body = resp.bytes().await.map_err(Error::Network)?;
        if !status.is_success() {
            return Err(Error::Api {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        #[derive(Deserialize)]
        struct Resp {
            #[serde(default)]
            generation: i64,
        }
        let r: Resp = serde_json::from_slice(&body).unwrap_or(Resp {
            generation: current_generation + 1,
        });
        Ok(UpdateRootOutcome::Updated {
            new_generation: r.generation,
        })
    }

    /// Upload an entire notebook bundle to the cloud as a new document.
    /// Atomically attaches it to the root index via optimistic-concurrency
    /// retries.
    pub async fn upload_bundle(&self, bundle: &Bundle) -> Result<UploadResult> {
        let doc_uuid = bundle.doc_uuid.to_string();
        let files = bundle_files(bundle);
        self.upload_files(&doc_uuid, &files).await
    }

    /// Upload a raw PDF as its own document (not converted to a native
    /// notebook) — the same document type reMarkable's own "Import" flow
    /// produces. Uses the identical open sync/v3 protocol `upload_bundle`
    /// does, not the Connect-gated `/doc/v2/files` REST endpoint (see
    /// `handle_ls`'s doc comment on why that endpoint 401s for non-Connect
    /// accounts).
    ///
    /// `.content` shape confirmed against `rmapi-js`'s `#putFile` (the
    /// reference client's shared epub/pdf upload path, MIT-licensed,
    /// https://github.com/erikbrinkman/rmapi-js) — the only place this
    /// project has found the PDF `.content` schema documented, since
    /// neither `rmscene` nor `rmc` cover the PDF/EPUB document type at
    /// all (they're native-notebook-only). Two fields look wrong but
    /// aren't: `pageCount`/`originalPageCount` are hardcoded to `1` and
    /// `pages` holds exactly one UUID regardless of the PDF's real page
    /// count — rmapi-js's own comment says this is deliberate ("for some
    /// reason we need to 'fake' the number of pages at 1"), presumably
    /// because the device recomputes real pagination from the PDF itself
    /// on first open and these fields are just an initial placeholder.
    pub async fn upload_pdf(
        &self,
        title: &str,
        pdf_bytes: Vec<u8>,
        parent: Option<&str>,
    ) -> Result<UploadResult> {
        let doc_uuid = Uuid::new_v4().to_string();
        let page_uuid = Uuid::new_v4().to_string();
        let now_ms = Utc::now().timestamp_millis().to_string();

        let metadata = serde_json::json!({
            "type": "DocumentType",
            "visibleName": title,
            "parent": parent.unwrap_or(""),
            "deleted": false,
            "metadatamodified": false,
            "modified": false,
            "pinned": false,
            "synced": false,
            "version": 1,
            "lastModified": now_ms,
            "lastOpened": "0",
            "lastOpenedPage": 0,
        });
        let content = serde_json::json!({
            "coverPageNumber": -1,
            "documentMetadata": {},
            "extraMetadata": {},
            "lineHeight": -1,
            "margins": 125,
            "orientation": "portrait",
            "fileType": "pdf",
            "formatVersion": 1,
            "tags": [],
            "fontName": "",
            "textAlignment": "justify",
            "textScale": 1,
            "zoomMode": "bestFit",
            // Deliberately 1, not the PDF's real page count -- see doc
            // comment above.
            "originalPageCount": 1,
            "pageCount": 1,
            "pageTags": [],
            "pages": [page_uuid],
            "redirectionPageMap": [0],
            "sizeInBytes": pdf_bytes.len().to_string(),
        });

        let files = vec![
            CloudFile {
                cloud_name: format!("{doc_uuid}.metadata"),
                bytes: serde_json::to_vec(&metadata)
                    .map_err(|e| Error::Other(format!("serialize .metadata: {e}")))?,
            },
            CloudFile {
                cloud_name: format!("{doc_uuid}.content"),
                bytes: serde_json::to_vec(&content)
                    .map_err(|e| Error::Other(format!("serialize .content: {e}")))?,
            },
            CloudFile {
                cloud_name: format!("{doc_uuid}.pagedata"),
                bytes: b"\n".to_vec(),
            },
            CloudFile {
                cloud_name: format!("{doc_uuid}.pdf"),
                bytes: pdf_bytes,
            },
        ];

        self.upload_files(&doc_uuid, &files).await
    }

    /// Create a folder via the open sync/v3 protocol: a `CollectionType`
    /// `.metadata` plus a `{"tags":[]}` `.content`, the same pair the device
    /// writes and `upload_raw_dir` restores. Replaces the legacy
    /// `/doc/v2` path, which 401s for non-Connect accounts and surfaced as a
    /// misleading "token expired" (6 Dec 2026).
    pub async fn create_folder(&self, name: &str, parent: Option<&str>) -> Result<UploadResult> {
        let folder_uuid = Uuid::new_v4().to_string();
        let now_ms = Utc::now().timestamp_millis();
        let files = folder_files(&folder_uuid, name, parent, now_ms)?;
        self.upload_files(&folder_uuid, &files).await
    }

    /// Upload a document already laid out in the cloud's raw file shape —
    /// `<doc>.metadata`, `<doc>.content`, optional `<doc>.pagedata` /
    /// `<doc>.pdf` / `<doc>.epub`, and `<doc>/<page>.rm` pages — exactly as
    /// it sits in `dir`. Used to restore backed-up documents (including
    /// folders, which are just a `CollectionType` `.metadata` + `.content`)
    /// byte-for-byte. See [`collect_raw_dir`] for the layout rules.
    pub async fn upload_raw_dir(&self, dir: &std::path::Path) -> Result<UploadResult> {
        let (doc_uuid, files) = collect_raw_dir(dir)?;
        self.upload_files(&doc_uuid, &files).await
    }

    /// Move a document or folder to a new parent folder by rewriting the
    /// `parent` field of its `.metadata` blob — the same edit the device
    /// makes when you move a file on-screen. Uses only the open sync/v3
    /// protocol (the Connect-gated `PATCH /doc/v2/files` would 401 for
    /// non-Connect accounts, see `handle_ls`).
    ///
    /// `new_parent` is a folder id, `""` for the root, or `"trash"`. The
    /// caller is responsible for checking the folder exists. Every other
    /// metadata field is preserved; `lastModified` is bumped so the device
    /// treats the cloud copy as newer. Returns the new root generation.
    pub async fn move_document(&self, doc_id: &str, new_parent: &str) -> Result<i64> {
        const MAX_ATTEMPTS: usize = 3;
        for attempt in 0..MAX_ATTEMPTS {
            let root = self.load_root().await?;
            let entry = root
                .entries
                .iter()
                .find(|e| e.id == doc_id)
                .ok_or_else(|| Error::InvalidResponse(format!("no document with id {doc_id}")))?;

            let doc_index_body = self
                .get_blob(&entry.hash, &format!("{doc_id}.docSchema"))
                .await?;
            let (doc_schema, doc_entries) = parse_index(&doc_index_body)?;
            let meta_entry = doc_entries
                .iter()
                .find(|e| e.id.ends_with(".metadata"))
                .ok_or_else(|| {
                    Error::InvalidResponse(format!("doc {doc_id} has no .metadata entry"))
                })?
                .clone();
            let meta_bytes = self.get_blob(&meta_entry.hash, &meta_entry.id).await?;
            let now_ms = Utc::now().timestamp_millis().to_string();
            let new_meta = set_metadata_parent(&meta_bytes, new_parent, &now_ms)?;

            let new_meta_hash = sha256_hex(&new_meta);
            self.put_blob(&new_meta_hash, &new_meta, &meta_entry.id)
                .await?;
            let new_doc_entries = replace_or_append(
                doc_entries.clone(),
                IndexEntry {
                    hash: new_meta_hash,
                    id: meta_entry.id.clone(),
                    subfiles: meta_entry.subfiles,
                    size: new_meta.len() as u64,
                },
            );

            let doc_body = serialize_index(doc_schema, doc_id, &new_doc_entries, false);
            let doc_index_hash = hash_index(doc_schema, &new_doc_entries, &doc_body)?;
            self.put_blob(&doc_index_hash, &doc_body, &format!("{doc_id}.docSchema"))
                .await?;

            let total_size: u64 = new_doc_entries.iter().map(|e| e.size).sum();
            let new_root_entries = replace_or_append(
                root.entries.clone(),
                IndexEntry {
                    hash: doc_index_hash,
                    id: doc_id.to_string(),
                    subfiles: new_doc_entries.len() as u32,
                    size: total_size,
                },
            );
            let root_body = serialize_index(root.schema, ".", &new_root_entries, true);
            let new_root_hash = hash_index(root.schema, &new_root_entries, &root_body)?;
            self.put_blob(&new_root_hash, &root_body, "root.docSchema")
                .await?;

            match self.update_root(&new_root_hash, root.generation).await? {
                UpdateRootOutcome::Updated { new_generation } => return Ok(new_generation),
                UpdateRootOutcome::GenerationRace if attempt + 1 < MAX_ATTEMPTS => continue,
                UpdateRootOutcome::GenerationRace => {
                    return Err(Error::Other(
                        "root generation race after 3 retries — try again".into(),
                    ));
                }
            }
        }
        unreachable!()
    }

    /// Shared upload path for [`upload_bundle`](Self::upload_bundle) and
    /// [`upload_pdf`](Self::upload_pdf): PUT every file blob, build the
    /// doc-index, and register it in the root index with retry-on-race.
    async fn upload_files(&self, doc_uuid: &str, files: &[CloudFile]) -> Result<UploadResult> {
        // 1. PUT every blob with its rm-filename.
        let mut doc_entries: Vec<IndexEntry> = Vec::with_capacity(files.len());
        for f in files {
            let hash = sha256_hex(&f.bytes);
            self.put_blob(&hash, &f.bytes, &f.cloud_name).await?;
            doc_entries.push(IndexEntry {
                hash,
                id: f.cloud_name.clone(),
                subfiles: 0,
                size: f.bytes.len() as u64,
            });
        }

        // 2. Up to a few retries on the root-generation race.
        const MAX_ATTEMPTS: usize = 3;
        for attempt in 0..MAX_ATTEMPTS {
            let root = self.load_root().await?;

            // Build the doc-index for our doc and PUT it.
            let doc_body = serialize_index(root.schema, doc_uuid, &doc_entries, false);
            let doc_index_hash = hash_index(root.schema, &doc_entries, &doc_body)?;
            self.put_blob(&doc_index_hash, &doc_body, &format!("{doc_uuid}.docSchema"))
                .await?;

            // Replace-or-append our doc into the root entries.
            let total_size: u64 = doc_entries.iter().map(|e| e.size).sum();
            let new_entry = IndexEntry {
                hash: doc_index_hash.clone(),
                id: doc_uuid.to_string(),
                subfiles: doc_entries.len() as u32,
                size: total_size,
            };
            let new_root_entries = replace_or_append(root.entries.clone(), new_entry);

            // Serialize + hash + upload new root index.
            let root_body = serialize_index(root.schema, ".", &new_root_entries, true);
            let new_root_hash = hash_index(root.schema, &new_root_entries, &root_body)?;
            self.put_blob(&new_root_hash, &root_body, "root.docSchema")
                .await?;

            // Atomically swap the root pointer.
            match self.update_root(&new_root_hash, root.generation).await? {
                UpdateRootOutcome::Updated { new_generation } => {
                    return Ok(UploadResult {
                        doc_id: doc_uuid.to_string(),
                        doc_index_hash,
                        new_root_hash,
                        new_generation,
                    });
                }
                UpdateRootOutcome::GenerationRace if attempt + 1 < MAX_ATTEMPTS => {
                    continue;
                }
                UpdateRootOutcome::GenerationRace => {
                    return Err(Error::Other(
                        "root generation race after 3 retries — try again".into(),
                    ));
                }
            }
        }
        unreachable!()
    }
}

fn validate_signed_upload_url(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw)
        .map_err(|e| Error::InvalidResponse(format!("invalid signed upload URL: {e}")))?;
    if url.scheme() != "https" {
        return Err(Error::InvalidResponse(
            "signed upload URL must use HTTPS".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(Error::InvalidResponse(
            "signed upload URL contains forbidden credentials or fragment".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| Error::InvalidResponse("signed upload URL has no host".into()))?;
    if !SIGNED_UPLOAD_HOST_SUFFIXES
        .iter()
        .any(|suffix| host.ends_with(suffix))
    {
        return Err(Error::InvalidResponse(format!(
            "signed upload URL host is not approved: {host}"
        )));
    }
    Ok(url)
}

/// What the root-update PUT returned.
#[derive(Debug)]
pub enum UpdateRootOutcome {
    Updated { new_generation: i64 },
    GenerationRace,
}

/// One row returned by [`SyncClient::list_documents`]. Shaped to match the
/// fields `rr ls` and the deprecated `cloud_api::FileItem` consumed, so
/// the CLI surface doesn't have to care which endpoint the data came from.
#[derive(Debug, Clone)]
pub struct DocumentInfo {
    pub id: String,
    pub visible_name: String,
    /// Either `"DocumentType"` or `"CollectionType"` (folder), matching the
    /// device-side metadata format.
    pub doc_type: String,
    pub parent: Option<String>,
    pub deleted: bool,
}

impl DocumentInfo {
    pub fn is_folder(&self) -> bool {
        self.doc_type == "CollectionType"
    }
}

/// Minimal view of a `.metadata` blob — only the fields `rr ls` needs.
/// Every field is optional because old documents on the cloud predate the
/// current schema and may omit pieces.
#[derive(Debug, Deserialize)]
struct DocMetaBlob {
    #[serde(rename = "visibleName", default)]
    visible_name: Option<String>,
    #[serde(rename = "type", default)]
    type_field: Option<String>,
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    deleted: Option<bool>,
}

/// One live page from a `.content` blob, in reading order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentPage {
    pub uuid: String,
    /// 1-based position in the document as the device shows it.
    pub position: usize,
    /// 1-based page of the original PDF/EPUB this page shows, when the
    /// document is an import and the page wasn't inserted on-device.
    pub source_page: Option<usize>,
}

/// Read the page list from a `.content` blob. Handles both layouts:
///
/// * `formatVersion` 1: `pages: [uuid…]` plus `redirectionPageMap: [i…]`
///   (`-1` = page inserted on-device).
/// * `formatVersion` 2 (current firmware): `cPages.pages: [{id, idx,
///   redir?, deleted?}…]`, ordered by the fractional index `idx.value`;
///   entries carrying `deleted` are gone.
///
/// Returns an empty list when the blob is unparseable — callers fall back
/// to doc-index order.
pub fn content_page_list(content: &[u8]) -> Vec<ContentPage> {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let to_source = |n: Option<i64>| n.filter(|n| *n >= 0).map(|n| n as usize + 1);

    if let Some(cpages) = v.pointer("/cPages/pages").and_then(|p| p.as_array()) {
        let mut live: Vec<(String, String, Option<usize>)> = cpages
            .iter()
            .filter(|p| p.get("deleted").is_none())
            .filter_map(|p| {
                let id = p.get("id")?.as_str()?.to_string();
                let idx = p
                    .pointer("/idx/value")
                    .and_then(|i| i.as_str())
                    .unwrap_or("")
                    .to_string();
                let redir = to_source(p.pointer("/redir/value").and_then(|r| r.as_i64()));
                Some((idx, id, redir))
            })
            .collect();
        live.sort_by(|a, b| a.0.cmp(&b.0));
        return live
            .into_iter()
            .enumerate()
            .map(|(i, (_, uuid, source_page))| ContentPage {
                uuid,
                position: i + 1,
                source_page,
            })
            .collect();
    }

    let pages = v.get("pages").and_then(|p| p.as_array());
    let redirs = v.get("redirectionPageMap").and_then(|p| p.as_array());
    let Some(pages) = pages else {
        return Vec::new();
    };
    pages
        .iter()
        .filter_map(|p| p.as_str())
        .enumerate()
        .map(|(i, uuid)| ContentPage {
            uuid: uuid.to_string(),
            position: i + 1,
            source_page: to_source(redirs.and_then(|r| r.get(i)).and_then(|r| r.as_i64())),
        })
        .collect()
}

/// Sort `.rm` index entries into the reading order given by a `.content`
/// blob's `pages` list (page uuids, no extension). Leaves `entries`
/// untouched if any entry's uuid is missing from `pages` — a partial
/// mapping is more likely a stale/mismatched `.content` than a real
/// ordering, and doc-index order is a safer fallback than a wrong sort.
fn sort_rm_ids_by_content_pages(entries: &mut [&IndexEntry], pages: &[String]) {
    let rank = |id: &str| -> Option<usize> {
        let file = id.rsplit('/').next().unwrap_or(id);
        let uuid = file.strip_suffix(".rm")?;
        pages.iter().position(|p| p == uuid)
    };
    if entries.iter().all(|e| rank(&e.id).is_some()) {
        entries.sort_by_key(|e| rank(&e.id));
    }
}

/// Summary returned by [`SyncClient::upload_bundle`].
#[derive(Debug, Clone)]
pub struct UploadResult {
    pub doc_id: String,
    pub doc_index_hash: String,
    pub new_root_hash: String,
    pub new_generation: i64,
}

/// Build the `.metadata` + `.content` pair for a new folder. Pure, so the
/// on-cloud shape can be tested without a network. `parent: None` means the
/// root, which the cloud spells as an empty string.
pub fn folder_files(
    folder_uuid: &str,
    name: &str,
    parent: Option<&str>,
    now_ms: i64,
) -> Result<Vec<CloudFile>> {
    let metadata = serde_json::json!({
        "type": "CollectionType",
        "visibleName": name,
        "parent": parent.unwrap_or(""),
        "deleted": false,
        "metadatamodified": false,
        "modified": false,
        "pinned": false,
        "synced": false,
        "version": 1,
        "lastModified": now_ms.to_string(),
    });
    Ok(vec![
        CloudFile {
            cloud_name: format!("{folder_uuid}.metadata"),
            bytes: serde_json::to_vec(&metadata)
                .map_err(|e| Error::Other(format!("serialize .metadata: {e}")))?,
        },
        CloudFile {
            cloud_name: format!("{folder_uuid}.content"),
            bytes: br#"{"tags":[]}"#.to_vec(),
        },
    ])
}

/// One file the cloud needs: bytes plus the friendly filename the server
/// stamps the blob with via `rm-filename` and the doc index references it
/// by.
pub struct CloudFile {
    pub cloud_name: String,
    pub bytes: Vec<u8>,
}

/// Read a raw document directory into the per-file list the cloud expects.
///
/// Invariants: `dir` holds exactly one top-level `<uuid>.metadata`; every
/// other file is either a top-level `<uuid>.<ext>` or lives under the
/// `<uuid>/` subdirectory (one level of nesting for pages, two for page
/// images). Any stray file is an error rather than silently uploaded.
/// The cloud name of each file is its path relative to `dir`, `/`-joined.
/// Returns files sorted by cloud name for deterministic doc-index hashes.
pub fn collect_raw_dir(dir: &std::path::Path) -> Result<(String, Vec<CloudFile>)> {
    let io_err = |path: &std::path::Path, source: std::io::Error| Error::Io {
        path: path.to_path_buf(),
        source,
    };

    let mut doc_uuid: Option<String> = None;
    for entry in std::fs::read_dir(dir).map_err(|e| io_err(dir, e))? {
        let entry = entry.map_err(|e| io_err(dir, e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(stem) = name.strip_suffix(".metadata") {
            if doc_uuid.is_some() {
                return Err(Error::Other(format!(
                    "{}: more than one .metadata file",
                    dir.display()
                )));
            }
            Uuid::parse_str(stem).map_err(|_| {
                Error::Other(format!(
                    "{}: '{name}' is not <uuid>.metadata",
                    dir.display()
                ))
            })?;
            doc_uuid = Some(stem.to_owned());
        }
    }
    let doc_uuid = doc_uuid
        .ok_or_else(|| Error::Other(format!("{}: no <uuid>.metadata file", dir.display())))?;

    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current).map_err(|e| io_err(&current, e))? {
            let entry = entry.map_err(|e| io_err(&current, e))?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| io_err(&path, e))?;
            if file_type.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path
                .strip_prefix(dir)
                .map_err(|e| Error::Other(format!("strip prefix: {e}")))?;
            let cloud_name = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if cloud_name == ".DS_Store" || cloud_name.ends_with("/.DS_Store") {
                continue;
            }
            let top_level_ok =
                cloud_name.starts_with(&format!("{doc_uuid}.")) && !cloud_name.contains('/');
            let nested_ok = cloud_name.starts_with(&format!("{doc_uuid}/"));
            if !top_level_ok && !nested_ok {
                return Err(Error::Other(format!(
                    "{}: unexpected file '{cloud_name}' (not part of doc {doc_uuid})",
                    dir.display()
                )));
            }
            let bytes = std::fs::read(&path).map_err(|e| io_err(&path, e))?;
            files.push(CloudFile { cloud_name, bytes });
        }
    }
    files.sort_by(|a, b| a.cloud_name.cmp(&b.cloud_name));
    Ok((doc_uuid, files))
}

/// Flatten a [`Bundle`] into the per-file list the cloud expects.
fn bundle_files(bundle: &Bundle) -> Vec<CloudFile> {
    let doc = bundle.doc_uuid.to_string();
    let mut out = Vec::with_capacity(3 + bundle.pages.len() * 2);
    out.push(CloudFile {
        cloud_name: format!("{doc}.metadata"),
        bytes: bundle.metadata_json.clone().into_bytes(),
    });
    out.push(CloudFile {
        cloud_name: format!("{doc}.content"),
        bytes: bundle.content_json.clone().into_bytes(),
    });
    out.push(CloudFile {
        cloud_name: format!("{doc}.pagedata"),
        bytes: bundle.pagedata.clone().into_bytes(),
    });
    for page in &bundle.pages {
        let pid = page.uuid.to_string();
        out.push(CloudFile {
            cloud_name: format!("{doc}/{pid}.rm"),
            bytes: page.rm_bytes.clone(),
        });
        out.push(CloudFile {
            cloud_name: format!("{doc}/{pid}-metadata.json"),
            bytes: page.metadata_json.clone().into_bytes(),
        });
        // Per-image PNG attachments live at
        // `<doc>/<page-uuid>/<image-uuid>.png` and ship as additional
        // blobs in the doc-index so the device knows to fetch them.
        for img in &page.images {
            out.push(CloudFile {
                cloud_name: format!("{doc}/{pid}/{}", img.filename),
                bytes: img.png_bytes.clone(),
            });
        }
    }
    out
}

/// Rewrite a `.metadata` blob's `parent` (and `lastModified`), keeping every
/// other field exactly as the device wrote it.
fn set_metadata_parent(meta_bytes: &[u8], new_parent: &str, now_ms: &str) -> Result<Vec<u8>> {
    let mut meta: serde_json::Value = serde_json::from_slice(meta_bytes)
        .map_err(|e| Error::InvalidResponse(format!("decode .metadata: {e}")))?;
    let obj = meta
        .as_object_mut()
        .ok_or_else(|| Error::InvalidResponse(".metadata is not a JSON object".into()))?;
    obj.insert(
        "parent".into(),
        serde_json::Value::String(new_parent.to_string()),
    );
    obj.insert(
        "lastModified".into(),
        serde_json::Value::String(now_ms.to_string()),
    );
    obj.insert("metadatamodified".into(), serde_json::Value::Bool(true));
    serde_json::to_vec(&meta).map_err(|e| Error::Other(format!("serialize .metadata: {e}")))
}

/// Insert `entry` into `entries`, replacing any existing entry with the
/// same `id`. Returns a new vector — callers want the original preserved.
fn replace_or_append(mut entries: Vec<IndexEntry>, entry: IndexEntry) -> Vec<IndexEntry> {
    if let Some(slot) = entries.iter_mut().find(|e| e.id == entry.id) {
        *slot = entry;
    } else {
        entries.push(entry);
    }
    entries
}

/// Parse a root or doc-index blob body. Format:
/// - Line 1: schema id (`3` or `4`).
/// - v4 only: optional totals line `0:<label>:<count>:<totalSize>`.
/// - Each subsequent line: `<hash>:<type>:<id>:<subfiles>:<size>`.
fn parse_index(body: &[u8]) -> Result<(Schema, Vec<IndexEntry>)> {
    let text = std::str::from_utf8(body)
        .map_err(|e| Error::InvalidResponse(format!("index blob is not utf-8: {e}")))?;
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let schema_line = lines
        .next()
        .ok_or_else(|| Error::InvalidResponse("empty index blob".into()))?;
    let schema = Schema::from_str(schema_line)?;

    let mut entries = Vec::new();
    let mut first_after_schema = true;
    for line in lines {
        // v4 totals row: "0:<label>:<count>:<totalSize>". Detected by 4
        // colon-separated fields whose first field is exactly "0".
        if schema == Schema::V4 && first_after_schema {
            first_after_schema = false;
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() == 4 && parts[0] == "0" {
                continue;
            }
        }
        first_after_schema = false;

        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 5 {
            continue;
        }
        let subfiles = parts[3].parse::<u32>().unwrap_or(0);
        let size = parts[4].parse::<u64>().unwrap_or(0);
        entries.push(IndexEntry {
            hash: parts[0].to_string(),
            id: parts[2].to_string(),
            subfiles,
            size,
        });
    }
    Ok((schema, entries))
}

/// Serialize an index blob. `label` is the docID for doc indexes or `"."`
/// for the root. `is_root` controls the per-entry "type" field, which is
/// `"80000000"` only for the v3 root and `"0"` everywhere else.
fn serialize_index(schema: Schema, label: &str, entries: &[IndexEntry], is_root: bool) -> Vec<u8> {
    let mut sorted: Vec<&IndexEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));

    let mut out = String::new();
    out.push_str(schema.as_str());
    out.push('\n');

    if schema == Schema::V4 && !label.is_empty() {
        let total: u64 = sorted.iter().map(|e| e.size).sum();
        out.push_str(&format!("0:{label}:{}:{}\n", sorted.len(), total));
    }

    let type_field = if schema == Schema::V3 && is_root {
        "80000000"
    } else {
        "0"
    };

    for e in sorted {
        out.push_str(&format!(
            "{}:{}:{}:{}:{}\n",
            e.hash, type_field, e.id, e.subfiles, e.size
        ));
    }
    out.into_bytes()
}

/// Compute the hash that goes into a parent (root pointer or parent
/// doc-index entry).
///
/// - v4: SHA-256 over the serialised blob bytes.
/// - v3: SHA-256 over the concatenation of the *binary-decoded* child
///   hashes, ordered by id. Yes, decoded — the server expects raw bytes
///   here, not the hex string.
fn hash_index(schema: Schema, entries: &[IndexEntry], body: &[u8]) -> Result<String> {
    match schema {
        Schema::V4 => Ok(sha256_hex(body)),
        Schema::V3 => {
            let mut sorted: Vec<&IndexEntry> = entries.iter().collect();
            sorted.sort_by(|a, b| a.id.cmp(&b.id));
            let mut hasher = Sha256::new();
            for e in sorted {
                let raw = hex::decode(&e.hash).map_err(|err| {
                    Error::InvalidResponse(format!("bad child hash {:?}: {err}", e.hash))
                })?;
                hasher.update(&raw);
            }
            Ok(hex::encode(hasher.finalize()))
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn crc32c_base64(data: &[u8]) -> String {
    let v: u32 = crc32c::crc32c(data);
    let bytes = v.to_be_bytes();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "3f2b6c1e-8d4a-4b7e-9c11-2a5d0e6f7a81";

    fn write(dir: &std::path::Path, rel: &str, bytes: &[u8]) {
        let path = dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn folder_files_root_and_parent() {
        let root = folder_files(DOC, "Inbox", None, 42).unwrap();
        assert_eq!(root.len(), 2);
        assert_eq!(root[0].cloud_name, format!("{DOC}.metadata"));
        assert_eq!(root[1].cloud_name, format!("{DOC}.content"));
        assert_eq!(root[1].bytes, br#"{"tags":[]}"#);
        let meta: serde_json::Value = serde_json::from_slice(&root[0].bytes).unwrap();
        assert_eq!(meta["type"], "CollectionType");
        assert_eq!(meta["visibleName"], "Inbox");
        assert_eq!(meta["parent"], "");
        assert_eq!(meta["deleted"], false);
        assert_eq!(meta["lastModified"], "42");

        let nested = folder_files(DOC, "Sub", Some("parent-uuid"), 42).unwrap();
        let meta: serde_json::Value = serde_json::from_slice(&nested[0].bytes).unwrap();
        assert_eq!(meta["parent"], "parent-uuid");
    }

    #[test]
    fn set_metadata_parent_changes_only_parent_and_timestamps() {
        let before = br#"{"visibleName":"Daily review","type":"DocumentType","parent":"old-folder","pinned":true,"deleted":false,"lastModified":"1"}"#;
        let after = set_metadata_parent(before, "new-folder", "1700000000000").unwrap();
        let v: serde_json::Value = serde_json::from_slice(&after).unwrap();
        assert_eq!(v["parent"], "new-folder");
        assert_eq!(v["lastModified"], "1700000000000");
        assert_eq!(v["visibleName"], "Daily review");
        assert_eq!(v["type"], "DocumentType");
        assert_eq!(v["pinned"], true);
        assert_eq!(v["deleted"], false);
    }

    #[test]
    fn set_metadata_parent_rejects_non_object() {
        assert!(set_metadata_parent(b"[]", "x", "1").is_err());
        assert!(set_metadata_parent(b"not json", "x", "1").is_err());
    }

    #[test]
    fn collect_raw_dir_reads_doc_layout_sorted() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), &format!("{DOC}.metadata"), b"{}");
        write(tmp.path(), &format!("{DOC}.content"), b"{}");
        write(tmp.path(), &format!("{DOC}/p2.rm"), b"rm2");
        write(tmp.path(), &format!("{DOC}/p1.rm"), b"rm1");
        write(tmp.path(), ".DS_Store", b"x");
        let (id, files) = collect_raw_dir(tmp.path()).unwrap();
        assert_eq!(id, DOC);
        let names: Vec<_> = files.iter().map(|f| f.cloud_name.clone()).collect();
        assert_eq!(
            names,
            vec![
                format!("{DOC}.content"),
                format!("{DOC}.metadata"),
                format!("{DOC}/p1.rm"),
                format!("{DOC}/p2.rm"),
            ]
        );
        assert_eq!(files[2].bytes, b"rm1");
    }

    #[test]
    fn collect_raw_dir_rejects_missing_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), &format!("{DOC}.content"), b"{}");
        assert!(collect_raw_dir(tmp.path()).is_err());
    }

    #[test]
    fn collect_raw_dir_rejects_stray_file() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), &format!("{DOC}.metadata"), b"{}");
        write(tmp.path(), "notes.txt", b"stray");
        assert!(collect_raw_dir(tmp.path()).is_err());
    }

    #[test]
    fn schema_round_trip() {
        assert_eq!(Schema::V3.as_str(), "3");
        assert_eq!(Schema::V4.as_str(), "4");
        assert!(matches!(Schema::from_str("3"), Ok(Schema::V3)));
        assert!(matches!(Schema::from_str("4"), Ok(Schema::V4)));
        assert!(Schema::from_str("5").is_err());
    }

    #[test]
    fn parse_v4_index_with_totals_row() {
        let body = b"4\n0:.:2:300\nabc:0:doc1:1:100\ndef:0:doc2:1:200\n";
        let (schema, entries) = parse_index(body).unwrap();
        assert_eq!(schema, Schema::V4);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].hash, "abc");
        assert_eq!(entries[0].id, "doc1");
        assert_eq!(entries[1].size, 200);
    }

    #[test]
    fn parse_v3_index_without_totals_row() {
        let body = b"3\nabc:80000000:doc1:1:100\ndef:80000000:doc2:1:200\n";
        let (schema, entries) = parse_index(body).unwrap();
        assert_eq!(schema, Schema::V3);
        assert_eq!(entries.len(), 2);
    }

    fn rm_entry(uuid: &str) -> IndexEntry {
        IndexEntry {
            hash: "h".into(),
            id: format!("{uuid}.rm"),
            subfiles: 0,
            size: 0,
        }
    }

    #[test]
    fn sorts_pages_into_content_reading_order() {
        let page_c = rm_entry("c");
        let page_a = rm_entry("a");
        let page_b = rm_entry("b");
        let mut entries = vec![&page_c, &page_a, &page_b];
        let pages = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        sort_rm_ids_by_content_pages(&mut entries, &pages);
        assert_eq!(
            entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            vec!["a.rm", "b.rm", "c.rm"]
        );
    }

    #[test]
    fn leaves_order_unchanged_when_a_page_is_missing_from_content() {
        let page_a = rm_entry("a");
        let page_b = rm_entry("b");
        let mut entries = vec![&page_b, &page_a];
        // "b" isn't listed -- a partial/stale mapping, not a real order.
        let pages = vec!["a".to_string()];
        sort_rm_ids_by_content_pages(&mut entries, &pages);
        assert_eq!(
            entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            vec!["b.rm", "a.rm"]
        );
    }

    #[test]
    fn sorts_doc_prefixed_page_ids() {
        // Cloud doc-index ids are "<doc>/<page>.rm", not bare "<page>.rm".
        let page_b = rm_entry("doc/b");
        let page_a = rm_entry("doc/a");
        let mut entries = vec![&page_b, &page_a];
        let pages = vec!["a".to_string(), "b".to_string()];
        sort_rm_ids_by_content_pages(&mut entries, &pages);
        assert_eq!(
            entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            vec!["doc/a.rm", "doc/b.rm"]
        );
    }

    #[test]
    fn content_page_list_reads_cpages_with_redir_and_deletes() {
        let content = br#"{"formatVersion":2,"cPages":{"pages":[
            {"id":"p3","idx":{"value":"bc"},"redir":{"value":2}},
            {"id":"p1","idx":{"value":"ba"},"redir":{"value":0}},
            {"id":"gone","idx":{"value":"bb"},"redir":{"value":1},"deleted":{"value":1}},
            {"id":"ins","idx":{"value":"bd"}}
        ]}}"#;
        let pages = content_page_list(content);
        assert_eq!(
            pages,
            vec![
                ContentPage {
                    uuid: "p1".into(),
                    position: 1,
                    source_page: Some(1)
                },
                ContentPage {
                    uuid: "p3".into(),
                    position: 2,
                    source_page: Some(3)
                },
                ContentPage {
                    uuid: "ins".into(),
                    position: 3,
                    source_page: None
                },
            ]
        );
    }

    #[test]
    fn content_page_list_reads_v1_pages_and_redirection_map() {
        let content = br#"{"pages":["a","b","c"],"redirectionPageMap":[0,-1,1]}"#;
        let pages = content_page_list(content);
        assert_eq!(pages[0].source_page, Some(1));
        assert_eq!(pages[1].source_page, None);
        assert_eq!(
            pages[2],
            ContentPage {
                uuid: "c".into(),
                position: 3,
                source_page: Some(2)
            }
        );
        assert!(content_page_list(b"nope").is_empty());
    }

    #[test]
    fn serialize_round_trips_through_parse() {
        let entries = vec![
            IndexEntry {
                hash: "deadbeef".repeat(8),
                id: "z.rm".into(),
                subfiles: 0,
                size: 42,
            },
            IndexEntry {
                hash: "cafebabe".repeat(8),
                id: "a.rm".into(),
                subfiles: 0,
                size: 7,
            },
        ];
        let body = serialize_index(Schema::V4, "docid", &entries, false);
        let (schema, parsed) = parse_index(&body).unwrap();
        assert_eq!(schema, Schema::V4);
        // Entries come back sorted by id, so a.rm before z.rm.
        assert_eq!(parsed[0].id, "a.rm");
        assert_eq!(parsed[1].id, "z.rm");
    }

    #[test]
    fn replace_or_append_replaces_by_id() {
        let entries = vec![
            IndexEntry {
                hash: "a".into(),
                id: "1".into(),
                subfiles: 0,
                size: 1,
            },
            IndexEntry {
                hash: "b".into(),
                id: "2".into(),
                subfiles: 0,
                size: 2,
            },
        ];
        let updated = replace_or_append(
            entries.clone(),
            IndexEntry {
                hash: "z".into(),
                id: "2".into(),
                subfiles: 0,
                size: 99,
            },
        );
        assert_eq!(updated.len(), 2);
        assert_eq!(updated.iter().find(|e| e.id == "2").unwrap().hash, "z");

        let appended = replace_or_append(
            entries,
            IndexEntry {
                hash: "c".into(),
                id: "3".into(),
                subfiles: 0,
                size: 3,
            },
        );
        assert_eq!(appended.len(), 3);
        assert_eq!(appended.last().unwrap().id, "3");
    }

    #[test]
    fn v4_hash_is_sha256_of_body() {
        let body = b"4\nabc:0:x:0:1\n";
        let entries = vec![IndexEntry {
            hash: "abc".into(),
            id: "x".into(),
            subfiles: 0,
            size: 1,
        }];
        let got = hash_index(Schema::V4, &entries, body).unwrap();
        assert_eq!(got, sha256_hex(body));
    }

    #[test]
    fn v3_hash_is_sha256_of_concatenated_decoded_child_hashes() {
        // Two children sorted by id; v3 hash is sha256 of decoded hashes,
        // sorted.
        let entries = vec![
            IndexEntry {
                hash: "aa".repeat(32), // 64 hex chars, valid 32 bytes
                id: "z".into(),
                subfiles: 0,
                size: 1,
            },
            IndexEntry {
                hash: "bb".repeat(32),
                id: "a".into(),
                subfiles: 0,
                size: 2,
            },
        ];
        // Expected: sha256(bytes("bb"*32) || bytes("aa"*32)) — sorted by id
        // means "a" first, then "z".
        let mut h = Sha256::new();
        h.update(hex::decode("bb".repeat(32)).unwrap());
        h.update(hex::decode("aa".repeat(32)).unwrap());
        let expected = hex::encode(h.finalize());
        let got = hash_index(Schema::V3, &entries, &[]).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn crc32c_matches_known_vector() {
        // From RFC 3720 Appendix B.4: CRC32C of "123456789" is 0xE3069283.
        let v = crc32c::crc32c(b"123456789");
        assert_eq!(v, 0xE306_9283);
    }

    #[test]
    fn urls_anchor_to_sync_host() {
        assert!(SYNC_HOST.contains("remarkable.com"));
        assert!(root_url().starts_with(SYNC_HOST));
        assert!(files_url("abc").starts_with(SYNC_HOST));
        assert!(files_url("abc").ends_with("/abc"));
    }
}
#[test]
fn signed_upload_url_requires_approved_https_host() {
    assert!(validate_signed_upload_url(
        "https://storage.googleapis.com/bucket/object?signature=test"
    )
    .is_ok());
    assert!(validate_signed_upload_url("http://storage.googleapis.com/bucket/object").is_err());
    assert!(validate_signed_upload_url("https://127.0.0.1/object").is_err());
    assert!(validate_signed_upload_url("https://example.com/object").is_err());
    assert!(validate_signed_upload_url("https://user@example.amazonaws.com/object").is_err());
}
