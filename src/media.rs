use crate::{
    chat::UploadedMediaInfo,
    server::{Room, Server, generate_id, generate_token},
    state::RoomInner,
};
use bytes::Bytes;
use http::{
    Method, Request, Response, StatusCode,
    header::{self, HeaderValue},
};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde::Serialize;
use std::{
    fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

pub const UNATTACHED_MEDIA_TTL: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
pub struct MediaAuth {
    pub room: Arc<Room>,
    pub user_id: String,
}

#[derive(Serialize)]
struct UploadResponse {
    media_id: String,
    url: String,
    mime: String,
    kind: String,
    size_bytes: u64,
}

#[derive(Serialize)]
pub struct GifResult {
    pub id: String,
    pub title: String,
    pub url: String,
    pub preview_url: String,
    pub width: i32,
    pub height: i32,
}

#[derive(Serialize)]
struct GifSearchResponse {
    enabled: bool,
    results: Vec<GifResult>,
}

fn json_response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response<Full<Bytes>> {
    let body = serde_json::json!({ "error": code, "message": message }).to_string();
    json_response(status, body)
}

/// Sniffs real MIME type from magic bytes instead of trusting Content-Type or file extension.
pub fn sniff_media_type(head: &[u8]) -> Option<(&'static str, &'static str, &'static str)> {
    // Returns (mime, extension, kind).
    if head.len() >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF {
        return Some(("image/jpeg", "jpg", "image"));
    }
    if head.len() >= 8 && &head[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some(("image/png", "png", "image"));
    }
    if head.len() >= 6 && (&head[..6] == b"GIF87a" || &head[..6] == b"GIF89a") {
        return Some(("image/gif", "gif", "gif"));
    }
    if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        return Some(("image/webp", "webp", "image"));
    }
    if head.len() >= 4 && &head[..4] == b"\x1A\x45\xDF\xA3" {
        return Some(("video/webm", "webm", "video"));
    }
    if head.len() >= 4 && &head[..4] == b"OggS" {
        return Some(("audio/ogg", "ogg", "audio"));
    }
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        let brand = &head[8..12];
        if matches!(brand, b"M4A " | b"M4B " | b"mp4a") {
            return Some(("audio/mp4", "m4a", "audio"));
        }
        return Some(("video/mp4", "mp4", "video"));
    }
    None
}

/// Strips EXIF/APP/COM metadata segments from a JPEG file in place for privacy.
fn strip_jpeg_metadata(path: &Path) -> io::Result<()> {
    let data = fs::read(path)?;
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return Ok(());
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut i = 2;
    while i + 1 < data.len() {
        if data[i] != 0xFF {
            break;
        }
        while i < data.len() && data[i] == 0xFF {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let marker = data[i];
        i += 1;
        // Start of Scan: copy the rest of the image stream verbatim.
        if marker == 0xDA || marker == 0xD9 {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&data[i..]);
            break;
        }
        // Standalone markers without a length field.
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            out.push(0xFF);
            out.push(marker);
            continue;
        }
        if i + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > data.len() {
            break;
        }
        // Drop APP1..=APP15 (EXIF, XMP, IPTC, GPS) and COM segments; keep APP0 (JFIF).
        let is_metadata = (0xE1..=0xEF).contains(&marker) || marker == 0xFE;
        if !is_metadata {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&data[i..i + seg_len]);
        }
        i += seg_len;
    }
    let tmp = path.with_extension("jpg.clean");
    fs::write(&tmp, out)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn is_safe_segment(s: &str) -> bool {
    if s.is_empty() || s.len() > 80 {
        return false;
    }
    let mut comps = Path::new(s).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                if let Some(byte) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    out.push(byte);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn extract_auth_token(request: &Request<Incoming>) -> Option<String> {
    if let Some(val) = request.headers().get(header::AUTHORIZATION)
        && let Ok(s) = val.to_str()
    {
        let token = s.strip_prefix("Bearer ").unwrap_or(s).trim();
        if !token.is_empty() {
            return Some(token.to_owned());
        }
    }
    if let Some(val) = request.headers().get("x-room-token")
        && let Ok(s) = val.to_str()
        && !s.trim().is_empty()
    {
        return Some(s.trim().to_owned());
    }
    request
        .uri()
        .query()
        .and_then(|q| query_param(q, "token"))
        .filter(|s| !s.is_empty())
}

impl Server {
    pub fn upload_root(&self) -> &Path {
        &self.config.upload_dir
    }

    pub fn room_upload_dir(&self, room_code: &str) -> PathBuf {
        self.upload_root().join(room_code)
    }

    /// Creates upload root if needed and deletes any leftover orphan folders from before restart.
    pub fn cleanup_orphan_uploads(&self) {
        let root = self.upload_root();
        if let Err(err) = fs::create_dir_all(root) {
            tracing::warn!(%err, dir = %root.display(), "Failed to create upload directory");
            return;
        }
        let active_codes: std::collections::HashSet<String> =
            self.registry.read().rooms.keys().cloned().collect();
        let Ok(entries) = fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() && !active_codes.contains(&name) {
                let _ = fs::remove_dir_all(&path);
                tracing::info!(room = %name, "Removed orphan upload folder");
            }
        }
    }

    pub fn ensure_media_token(&self, room: &Arc<Room>, user_id: &str) -> String {
        let mut reg = self.registry.write();
        if let Some(existing) = reg.media_tokens.iter().find_map(|(tok, auth)| {
            (Arc::ptr_eq(&auth.room, room) && auth.user_id == user_id).then(|| tok.clone())
        }) {
            return existing;
        }
        let token = generate_token();
        reg.media_tokens.insert(
            token.clone(),
            MediaAuth {
                room: room.clone(),
                user_id: user_id.to_owned(),
            },
        );
        token
    }

    pub fn revoke_user_media_tokens(&self, room: &Arc<Room>, user_id: &str) {
        self.registry
            .write()
            .media_tokens
            .retain(|_, auth| !(Arc::ptr_eq(&auth.room, room) && auth.user_id == user_id));
    }

    pub fn resolve_media_auth(&self, token: &str) -> Option<MediaAuth> {
        self.registry.read().media_tokens.get(token).cloned()
    }

    /// Immediately deletes every uploaded file and revokes all media tokens for a closed room.
    pub fn wipe_room_media(&self, room_code: &str, inner: &mut RoomInner, media_bytes: u64) {
        inner.chat.media_files.clear();
        inner.chat.upload_bytes = 0;
        let dir = self.room_upload_dir(room_code);
        if dir.exists()
            && let Err(err) = fs::remove_dir_all(&dir)
        {
            tracing::warn!(%err, room = %room_code, "Failed to delete room upload directory");
        }
        if media_bytes > 0 {
            let mut global = self.global_upload_bytes.lock();
            *global = global.saturating_sub(media_bytes);
        }
        self.registry
            .write()
            .media_tokens
            .retain(|_, auth| auth.room.code != room_code);
    }

    /// Deletes a single uploaded media file from disk and frees its quota counters.
    pub fn delete_media_file(&self, room_code: &str, inner: &mut RoomInner, media_id: &str) {
        let Some(info) = inner.chat.media_files.remove(media_id) else {
            return;
        };
        inner.chat.upload_bytes = inner.chat.upload_bytes.saturating_sub(info.size_bytes);
        {
            let mut global = self.global_upload_bytes.lock();
            *global = global.saturating_sub(info.size_bytes);
        }
        let path = self.room_upload_dir(room_code).join(&info.filename);
        let _ = fs::remove_file(path);
    }

    /// Sweeps uploaded files that were never attached to a chat message within the TTL.
    pub fn sweep_unattached_media(&self) {
        let rooms: Vec<Arc<Room>> = self.registry.read().rooms.values().cloned().collect();
        let now = Instant::now();
        for room in rooms {
            let mut inner = room.inner.write();
            let stale: Vec<String> = inner
                .chat
                .media_files
                .iter()
                .filter(|(_, info)| {
                    !info.attached_to_message && now.duration_since(info.created_at) >= UNATTACHED_MEDIA_TTL
                })
                .map(|(id, _)| id.clone())
                .collect();
            for media_id in stale {
                self.delete_media_file(&room.code, &mut inner, &media_id);
            }
        }
    }

    /// Handles POST /media/upload streaming straight to disk so VPS RAM stays tiny.
    pub async fn handle_media_upload(
        self: Arc<Self>,
        request: Request<Incoming>,
    ) -> Response<Full<Bytes>> {
        if request.method() != Method::POST {
            return json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "Use POST");
        }
        let Some(token) = extract_auth_token(&request) else {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized", "Missing room media token");
        };
        let Some(auth) = self.resolve_media_auth(&token) else {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized", "Invalid or expired room media token");
        };
        if !self.registry.read().registered(&auth.room) {
            return json_error(StatusCode::GONE, "room_closed", "Room is no longer active");
        }
        {
            let inner = auth.room.inner.read();
            let is_host = inner.host_id == auth.user_id;
            if (!inner.chat.enabled && !is_host)
                || (inner.chat.muted_users.contains(&auth.user_id) && !is_host)
            {
                return json_error(StatusCode::FORBIDDEN, "chat_restricted", "You cannot upload media right now");
            }
        }

        let max_file = self.config.max_upload_bytes;
        let max_room = self.config.max_room_upload_bytes;
        let max_global = self.config.max_global_upload_bytes;

        if let Some(cl) = request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            && cl > max_file
        {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "file_too_large",
                "File exceeds the 10 MB per-file limit",
            );
        }

        let media_id = generate_id("med");
        let room_dir = self.room_upload_dir(&auth.room.code);
        if let Err(err) = fs::create_dir_all(&room_dir) {
            tracing::error!(%err, "Failed to create room upload directory");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "io_error", "Storage unavailable");
        }
        let tmp_path = room_dir.join(format!("{media_id}.part"));
        let mut file = match fs::File::create(&tmp_path) {
            Ok(f) => f,
            Err(err) => {
                tracing::error!(%err, "Failed to create temp upload file");
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "io_error", "Storage unavailable");
            }
        };

        let mut body = request.into_body();
        let mut total: u64 = 0;
        let mut header_buf: Vec<u8> = Vec::with_capacity(32);

        while let Some(frame_res) = body.frame().await {
            let Ok(frame) = frame_res else {
                let _ = fs::remove_file(&tmp_path);
                return json_error(StatusCode::BAD_REQUEST, "read_error", "Upload stream interrupted");
            };
            let Ok(chunk) = frame.into_data() else {
                continue;
            };
            total = total.saturating_add(chunk.len() as u64);
            if total > max_file {
                let _ = fs::remove_file(&tmp_path);
                return json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "file_too_large",
                    "File exceeds the 10 MB per-file limit",
                );
            }
            if header_buf.len() < 32 {
                let take = (32 - header_buf.len()).min(chunk.len());
                header_buf.extend_from_slice(&chunk[..take]);
            }
            if file.write_all(&chunk).is_err() {
                let _ = fs::remove_file(&tmp_path);
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "io_error", "Failed writing media");
            }
        }
        if total == 0 {
            let _ = fs::remove_file(&tmp_path);
            return json_error(StatusCode::BAD_REQUEST, "empty_file", "Uploaded file is empty");
        }
        drop(file);

        let Some((mime, ext, kind)) = sniff_media_type(&header_buf) else {
            let _ = fs::remove_file(&tmp_path);
            return json_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media",
                "Allowed types: JPEG, PNG, GIF, WebP, MP4, WebM, OGG, M4A",
            );
        };

        // Reserve room and global disk quota atomically.
        let final_filename = format!("{media_id}.{ext}");
        let final_path = room_dir.join(&final_filename);
        let size_bytes = {
            let mut global = self.global_upload_bytes.lock();
            if global.saturating_add(total) > max_global {
                let _ = fs::remove_file(&tmp_path);
                return json_error(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "server_storage_full",
                    "Server ephemeral media quota reached",
                );
            }
            let inner = auth.room.inner.read();
            if inner.chat.upload_bytes.saturating_add(total) > max_room {
                let _ = fs::remove_file(&tmp_path);
                return json_error(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "room_storage_full",
                    "Room exceeds the 100 MB media limit",
                );
            }
            drop(inner);
            if fs::rename(&tmp_path, &final_path).is_err() {
                let _ = fs::remove_file(&tmp_path);
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "io_error", "Failed finalizing media");
            }
            if mime == "image/jpeg" {
                let _ = strip_jpeg_metadata(&final_path);
            }
            let actual_size = fs::metadata(&final_path).map(|m| m.len()).unwrap_or(total);
            *global = global.saturating_add(actual_size);
            actual_size
        };

        {
            // Obey lock order: registry before room.inner.
            let registry = self.registry.read();
            let mut inner = auth.room.inner.write();
            if !registry.registered(&auth.room) {
                // Room closed while uploading — wipe immediately!
                let _ = fs::remove_file(&final_path);
                let mut global = self.global_upload_bytes.lock();
                *global = global.saturating_sub(size_bytes);
                return json_error(StatusCode::GONE, "room_closed", "Room closed during upload");
            }
            inner.chat.upload_bytes = inner.chat.upload_bytes.saturating_add(size_bytes);
            inner.chat.media_files.insert(
                media_id.clone(),
                UploadedMediaInfo {
                    media_id: media_id.clone(),
                    filename: final_filename.clone(),
                    mime: mime.into(),
                    kind: kind.into(),
                    size_bytes,
                    width: 0,
                    height: 0,
                    uploader_user_id: auth.user_id,
                    attached_to_message: false,
                    created_at: Instant::now(),
                },
            );
        }

        let payload = serde_json::to_vec(&UploadResponse {
            media_id,
            url: format!("/media/{}/{}", auth.room.code, final_filename),
            mime: mime.into(),
            kind: kind.into(),
            size_bytes,
        })
        .unwrap_or_default();
        json_response(StatusCode::OK, payload)
    }

    /// Handles GET /media/<room_code>/<filename> with active room token authentication.
    pub fn handle_media_get(
        &self,
        request: &Request<Incoming>,
        room_code: &str,
        filename: &str,
    ) -> Response<Full<Bytes>> {
        if request.method() != Method::GET && request.method() != Method::HEAD {
            return json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "Use GET");
        }
        if !is_safe_segment(room_code) || !is_safe_segment(filename) {
            return json_error(StatusCode::BAD_REQUEST, "invalid_path", "Invalid media path");
        }
        let Some(token) = extract_auth_token(request) else {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized", "Missing room media token");
        };
        let Some(auth) = self.resolve_media_auth(&token) else {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized", "Invalid room media token");
        };
        let mime = {
            // Obey lock order: registry before room.inner.
            let registry = self.registry.read();
            if auth.room.code != room_code || !registry.registered(&auth.room) {
                return json_error(StatusCode::NOT_FOUND, "not_found", "Media not found");
            }
            let inner = auth.room.inner.read();
            inner
                .chat
                .media_files
                .values()
                .find(|info| info.filename == filename)
                .map(|info| info.mime.clone())
        };
        let Some(mime) = mime else {
            return json_error(StatusCode::NOT_FOUND, "not_found", "Media not found or deleted");
        };
        let path = self.room_upload_dir(room_code).join(filename);
        let Ok(mut file) = fs::File::open(&path) else {
            return json_error(StatusCode::NOT_FOUND, "not_found", "Media not found or deleted");
        };
        let mut buf = Vec::new();
        let max_file = self.config.max_upload_bytes;
        if file
            .take(max_file + 1)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() as u64 > max_file
        {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "read_error", "Failed reading media");
        }
        let mut response = Response::new(Full::new(Bytes::from(buf)));
        *response.status_mut() = StatusCode::OK;
        if let Ok(hv) = HeaderValue::from_str(&mime) {
            response.headers_mut().insert(header::CONTENT_TYPE, hv);
        }
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, private"),
        );
        response.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        response
    }

    /// Proxies Klipy GIF and sticker search/trending so KLIPY_API_KEY stays strictly on the server.
    pub async fn handle_klipy_proxy(
        self: Arc<Self>,
        request: Request<Incoming>,
        kind: &str,
        trending: bool,
    ) -> Response<Full<Bytes>> {
        if request.method() != Method::GET {
            return json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", "Use GET");
        }
        let Some(token) = extract_auth_token(&request) else {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized", "Missing room media token");
        };
        if self.resolve_media_auth(&token).is_none() {
            return json_error(StatusCode::UNAUTHORIZED, "unauthorized", "Invalid room media token");
        }
        if self.config.klipy_api_key.is_empty() {
            let body = serde_json::to_vec(&GifSearchResponse {
                enabled: false,
                results: Vec::new(),
            })
            .unwrap_or_default();
            return json_response(StatusCode::OK, body);
        }
        let query = request
            .uri()
            .query()
            .and_then(|q| query_param(q, "q"))
            .unwrap_or_default();
        let trimmed = query.trim();
        let key_encoded = percent_encode(&self.config.klipy_api_key);
        let segment = if kind == "stickers" {
            "stickers"
        } else {
            "gifs"
        };
        let url = if trending || trimmed.is_empty() {
            format!("https://api.klipy.com/api/v1/{key_encoded}/{segment}/trending?per_page=24")
        } else {
            format!(
                "https://api.klipy.com/api/v1/{key_encoded}/{segment}/search?q={}&per_page=24",
                percent_encode(trimmed)
            )
        };
        // Pass URL via curl stdin config so the API key never appears in process argv.
        // Run blocking std::process::Command on spawn_blocking to avoid adding tokio process/io-util features.
        let curl_cfg = format!("url = \"{}\"\n", url.replace('\\', "\\\\").replace('"', "\\\""));
        let stdout = tokio::task::spawn_blocking(move || -> Option<Vec<u8>> {
            let mut child = std::process::Command::new("curl")
                .args(["-sS", "--max-time", "10", "-K", "-"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .ok()?;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(curl_cfg.as_bytes());
            }
            let out = child.wait_with_output().ok()?;
            out.status.success().then_some(out.stdout)
        })
        .await;
        let Ok(Some(raw)) = stdout else {
            return json_error(StatusCode::BAD_GATEWAY, "gif_proxy_error", "GIF upstream error");
        };
        let results = parse_klipy_results(&raw, &self.config.allowed_gif_hosts);
        let body = serde_json::to_vec(&GifSearchResponse {
            enabled: true,
            results,
        })
        .unwrap_or_default();
        json_response(StatusCode::OK, body)
    }
}

fn parse_klipy_results(raw: &[u8], allowed_hosts: &[String]) -> Vec<GifResult> {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let items = val
        .pointer("/data/data")
        .or_else(|| val.pointer("/data"))
        .and_then(|v| v.as_array());
    let Some(items) = items else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let id = item
                .get("id")
                .map(|v| v.to_string().trim_matches('"').to_owned())
                .unwrap_or_default();
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let full_node = item
                .pointer("/file/md/gif")
                .or_else(|| item.pointer("/file/md/webp"))
                .or_else(|| item.pointer("/file/hd/gif"))
                .or_else(|| item.pointer("/file/hd/webp"))
                .or_else(|| item.pointer("/file/sm/gif"))
                .or_else(|| item.pointer("/file/sm/webp"));
            let preview_node = item
                .pointer("/file/sm/webp")
                .or_else(|| item.pointer("/file/sm/gif"))
                .or_else(|| item.pointer("/file/xs/webp"))
                .or_else(|| item.pointer("/file/xs/gif"))
                .or(full_node);
            let url = full_node?.get("url")?.as_str()?.to_owned();
            if !crate::chat::is_allowed_gif_url(&url, allowed_hosts) {
                return None;
            }
            let preview_url = preview_node
                .and_then(|n| n.get("url"))
                .and_then(|v| v.as_str())
                .filter(|u| crate::chat::is_allowed_gif_url(u, allowed_hosts))
                .unwrap_or(&url)
                .to_owned();
            let width = full_node
                .and_then(|n| n.get("width"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            let height = full_node
                .and_then(|n| n.get("height"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            Some(GifResult {
                id,
                title,
                url,
                preview_url,
                width,
                height,
            })
        })
        .take(24)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_byte_sniffer_accepts_expected_types_only() {
        assert_eq!(sniff_media_type(b"\xFF\xD8\xFF\xE0xxxx"), Some(("image/jpeg", "jpg", "image")));
        assert_eq!(sniff_media_type(b"\x89PNG\r\n\x1a\nxxxx"), Some(("image/png", "png", "image")));
        assert_eq!(sniff_media_type(b"GIF89a0000"), Some(("image/gif", "gif", "gif")));
        assert_eq!(sniff_media_type(b"RIFF1234WEBP"), Some(("image/webp", "webp", "image")));
        assert_eq!(sniff_media_type(b"\x00\x00\x00\x18ftypmp42"), Some(("video/mp4", "mp4", "video")));
        assert_eq!(sniff_media_type(b"\x00\x00\x00\x18ftypM4A "), Some(("audio/mp4", "m4a", "audio")));
        assert_eq!(sniff_media_type(b"OggS\x00\x02\x00\x00"), Some(("audio/ogg", "ogg", "audio")));
        assert_eq!(sniff_media_type(b"<!DOCTYPE html>"), None);
    }

    #[test]
    fn path_segment_check_blocks_traversal() {
        assert!(is_safe_segment("ABCDEFGH"));
        assert!(is_safe_segment("med_1234abcd.jpg"));
        assert!(!is_safe_segment("../secret"));
        assert!(!is_safe_segment("a/b"));
        assert!(!is_safe_segment(""));
    }
}
