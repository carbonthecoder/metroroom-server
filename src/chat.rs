use crate::{
    client::{Client, broadcast},
    config::*,
    server::{AppResult, RequestContext, Room, Server, current_room, decode, error, generate_id, require_host},
    state::{Member, RoomInner},
    validation::sanitize_string,
    wire::{DecodedRequest, pb},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};

pub const MAX_CHAT_HISTORY: usize = 100;
pub const MAX_CHAT_TEXT_LENGTH: usize = 500;
pub const MAX_EMOJI_BYTES: usize = 32;
pub const MAX_REACTIONS_PER_MESSAGE: usize = 16;
pub const MAX_CHAT_MSGS_PER_WINDOW: usize = 8;
pub const CHAT_RATE_WINDOW: Duration = Duration::from_secs(5);
pub const FLOATING_REACTION_COOLDOWN: Duration = Duration::from_millis(350);

#[derive(Clone, Debug)]
pub struct ChatMessageRecord {
    pub message_id: String,
    pub client_msg_id: String,
    pub user_id: String,
    pub username: String,
    pub timestamp_ms: i64,
    pub text: String,
    pub reply_to_id: String,
    pub media_id: String,
    pub media_url: String,
    pub media_mime: String,
    pub media_width: i32,
    pub media_height: i32,
    pub media_kind: String,
    pub gif_url: String,
    pub track_id: String,
    pub track_title: String,
    pub track_position_ms: i64,
    /// Ordered list of (emoji, user_ids).
    pub reactions: Vec<(String, Vec<String>)>,
    pub deleted: bool,
    pub is_system: bool,
}

impl ChatMessageRecord {
    pub fn to_proto(&self) -> pb::ChatMessagePayload {
        pb::ChatMessagePayload {
            message_id: self.message_id.clone(),
            client_msg_id: self.client_msg_id.clone(),
            user_id: self.user_id.clone(),
            username: self.username.clone(),
            timestamp_ms: self.timestamp_ms,
            text: if self.deleted {
                String::new()
            } else {
                self.text.clone()
            },
            reply_to_id: self.reply_to_id.clone(),
            media_id: if self.deleted {
                String::new()
            } else {
                self.media_id.clone()
            },
            media_url: if self.deleted {
                String::new()
            } else {
                self.media_url.clone()
            },
            media_mime: if self.deleted {
                String::new()
            } else {
                self.media_mime.clone()
            },
            media_width: if self.deleted { 0 } else { self.media_width },
            media_height: if self.deleted { 0 } else { self.media_height },
            media_kind: if self.deleted {
                String::new()
            } else {
                self.media_kind.clone()
            },
            gif_url: if self.deleted {
                String::new()
            } else {
                self.gif_url.clone()
            },
            track_id: self.track_id.clone(),
            track_title: self.track_title.clone(),
            track_position_ms: self.track_position_ms,
            reactions: self
                .reactions
                .iter()
                .filter(|(_, users)| !users.is_empty())
                .map(|(emoji, users)| pb::ChatReactionEntry {
                    emoji: emoji.clone(),
                    user_ids: users.clone(),
                })
                .collect(),
            deleted: self.deleted,
            is_system: self.is_system,
        }
    }
}

#[derive(Debug)]
pub struct RoomChat {
    pub enabled: bool,
    pub messages: VecDeque<ChatMessageRecord>,
    pub muted_users: HashSet<String>,
    /// Per-user sliding window timestamps for chat send rate limiting.
    send_times: HashMap<String, VecDeque<Instant>>,
    /// Per-user last floating reaction timestamp.
    floating_times: HashMap<String, Instant>,
    /// Ephemeral upload bytes tracked on disk for this room.
    pub upload_bytes: u64,
    /// Map of media_id -> (relative_filename, mime, kind, uploader_user_id) for active files in this room.
    pub media_files: HashMap<String, UploadedMediaInfo>,
}

#[derive(Clone, Debug)]
pub struct UploadedMediaInfo {
    pub media_id: String,
    pub filename: String,
    pub mime: String,
    pub kind: String,
    pub size_bytes: u64,
    pub width: i32,
    pub height: i32,
    pub uploader_user_id: String,
    pub attached_to_message: bool,
    pub created_at: Instant,
}

impl Default for RoomChat {
    fn default() -> Self {
        Self {
            enabled: true,
            messages: VecDeque::new(),
            muted_users: HashSet::new(),
            send_times: HashMap::new(),
            floating_times: HashMap::new(),
            upload_bytes: 0,
            media_files: HashMap::new(),
        }
    }
}

impl RoomChat {
    pub fn check_send_rate(&mut self, user_id: &str) -> bool {
        let now = Instant::now();
        let entry = self.send_times.entry(user_id.to_owned()).or_default();
        while entry
            .front()
            .is_some_and(|t| now.duration_since(*t) >= CHAT_RATE_WINDOW)
        {
            entry.pop_front();
        }
        if entry.len() >= MAX_CHAT_MSGS_PER_WINDOW {
            return false;
        }
        entry.push_back(now);
        true
    }

    pub fn check_floating_rate(&mut self, user_id: &str) -> bool {
        let now = Instant::now();
        if self
            .floating_times
            .get(user_id)
            .is_some_and(|last| now.duration_since(*last) < FLOATING_REACTION_COOLDOWN)
        {
            return false;
        }
        self.floating_times.insert(user_id.to_owned(), now);
        true
    }

    pub fn push_message(&mut self, msg: ChatMessageRecord) -> Option<String> {
        let mut evicted_media = None;
        self.messages.push_back(msg);
        while self.messages.len() > MAX_CHAT_HISTORY {
            if let Some(old) = self.messages.pop_front()
                && !old.media_id.is_empty()
            {
                evicted_media = Some(old.media_id);
            }
        }
        evicted_media
    }

    pub fn remove_user_state(&mut self, user_id: &str) {
        self.muted_users.remove(user_id);
        self.send_times.remove(user_id);
        self.floating_times.remove(user_id);
    }

    pub fn muted_list(&self) -> Vec<String> {
        let mut list: Vec<String> = self.muted_users.iter().cloned().collect();
        list.sort();
        list
    }
}

fn sanitize_emoji(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EMOJI_BYTES {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some(trimmed.to_owned())
}

pub fn is_allowed_gif_url(url: &str, allowed_hosts: &[String]) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TRACK_URL_LENGTH {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return false;
    };
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    allowed_hosts.iter().any(|allowed| {
        let allowed = allowed.to_ascii_lowercase();
        host == allowed || host.ends_with(&format!(".{allowed}"))
    })
}

fn chat_listeners<'a>(inner: &'a RoomInner) -> impl Iterator<Item = &'a Arc<Client>> {
    inner.online().filter(|c| c.has_feature(FEATURE_CHAT))
}

impl Server {
    /// Sends the current chat history, moderation state, and HTTP media token to a joining or reconnecting client.
    pub(crate) fn send_chat_history(&self, room: &Arc<Room>, client: &Arc<Client>) {
        if !client.has_feature(FEATURE_CHAT) {
            return;
        }
        // Obey lock order: read member_id from room.inner first, release it, then acquire registry.
        let member_id = room
            .inner
            .read()
            .seat_of(client)
            .map(|member| member.id.clone());
        let media_token = member_id
            .map(|id| self.ensure_media_token(room, &id))
            .unwrap_or_default();
        let payload = {
            let inner = room.inner.read();
            pb::ChatHistoryPayload {
                messages: inner.chat.messages.iter().map(ChatMessageRecord::to_proto).collect(),
                chat_enabled: inner.chat.enabled,
                muted_user_ids: inner.chat.muted_list(),
                media_token,
                media_enabled: true,
                gifs_enabled: !self.config.klipy_api_key.is_empty(),
            }
        };
        client.send(MSG_TYPE_CHAT_HISTORY, &payload, 0);
    }

    pub(crate) async fn chat_send(
        &self,
        client: &Arc<Client>,
        request: &DecodedRequest,
        context: &mut RequestContext,
    ) -> AppResult {
        let p: pb::ChatSendPayload = decode(request, "Invalid chat message payload")?;
        let room = current_room(client)?;
        let _gate = room.sync_gate.lock().await;
        let (record, evicted_media) = {
            let mut inner = room.inner.write();
            let member = inner
                .seat_of(client)
                .ok_or_else(|| error("not_in_room", "You are not in a room"))?;
            let user_id = member.id.clone();
            let username = member.username.clone();
            let is_host = user_id == inner.host_id;
            if !inner.chat.enabled && !is_host {
                return Err(error("chat_disabled", "Host has disabled chat for this room"));
            }
            if inner.chat.muted_users.contains(&user_id) && !is_host {
                return Err(error("chat_muted", "You are muted in chat"));
            }
            if !inner.chat.check_send_rate(&user_id) {
                return Err(error("chat_rate_limited", "Sending messages too fast"));
            }

            let text = sanitize_string(&p.text, MAX_CHAT_TEXT_LENGTH);
            let client_msg_id = sanitize_string(&p.client_msg_id, 64);
            let reply_to_id = {
                let id = sanitize_string(&p.reply_to_id, 64);
                if !id.is_empty() && inner.chat.messages.iter().any(|m| m.message_id == id) {
                    id
                } else {
                    String::new()
                }
            };

            let gif_url = if p.gif_url.is_empty() {
                String::new()
            } else if is_allowed_gif_url(&p.gif_url, &self.config.allowed_gif_hosts) {
                p.gif_url.trim().to_owned()
            } else {
                return Err(error("invalid_gif_url", "GIF host is not allowed"));
            };

            let mut media_id = String::new();
            let mut media_url = String::new();
            let mut media_mime = String::new();
            let mut media_width = 0;
            let mut media_height = 0;
            let mut media_kind = String::new();

            if !p.media_id.is_empty() {
                let requested_id = sanitize_string(&p.media_id, 64);
                let info = inner
                    .chat
                    .media_files
                    .get_mut(&requested_id)
                    .ok_or_else(|| error("media_not_found", "Uploaded media not found or expired"))?;
                if info.uploader_user_id != user_id {
                    return Err(error("media_forbidden", "You did not upload this media"));
                }
                if info.attached_to_message {
                    return Err(error("media_already_used", "Media already attached to a message"));
                }
                info.attached_to_message = true;
                media_id = info.media_id.clone();
                media_url = format!("/media/{}/{}", room.code, info.filename);
                media_mime = info.mime.clone();
                media_kind = info.kind.clone();
                media_width = info.width.clamp(0, 8192);
                media_height = info.height.clamp(0, 8192);
            } else if !gif_url.is_empty() {
                media_kind = if p.media_kind == "sticker" {
                    "sticker".into()
                } else {
                    "gif".into()
                };
                media_width = p.media_width.clamp(0, 4096);
                media_height = p.media_height.clamp(0, 4096);
            }

            let track_id = sanitize_string(&p.track_id, MAX_TRACK_ID_LENGTH);
            let track_title = if track_id.is_empty() {
                String::new()
            } else {
                sanitize_string(&p.track_title, MAX_TRACK_TITLE_LENGTH)
            };
            let track_position_ms = if track_id.is_empty() {
                0
            } else {
                p.track_position_ms.clamp(0, MAX_TRACK_DURATION)
            };

            if text.is_empty() && media_id.is_empty() && gif_url.is_empty() && track_id.is_empty() {
                return Err(error("empty_message", "Message cannot be empty"));
            }

            let record = ChatMessageRecord {
                message_id: generate_id("msg"),
                client_msg_id,
                user_id,
                username,
                timestamp_ms: self.now_ms(),
                text,
                reply_to_id,
                media_id,
                media_url,
                media_mime,
                media_width,
                media_height,
                media_kind,
                gif_url,
                track_id,
                track_title,
                track_position_ms,
                reactions: Vec::new(),
                deleted: false,
                is_system: false,
            };
            let proto = record.to_proto();
            let evicted = inner.chat.push_message(record);
            broadcast(
                chat_listeners(&inner).filter(|c| !Arc::ptr_eq(c, client)),
                MSG_TYPE_CHAT_MESSAGE,
                &proto,
            );
            (proto, evicted)
        };
        if let Some(evicted_id) = evicted_media {
            self.delete_media_file(&room.code, &mut room.inner.write(), &evicted_id);
        }
        context.reply(client, MSG_TYPE_CHAT_MESSAGE, &record);
        Ok(())
    }

    pub(crate) async fn chat_react(
        &self,
        client: &Arc<Client>,
        request: &DecodedRequest,
    ) -> AppResult {
        let p: pb::ChatReactPayload = decode(request, "Invalid reaction payload")?;
        let emoji = sanitize_emoji(&p.emoji)
            .ok_or_else(|| error("invalid_emoji", "Invalid emoji"))?;
        let msg_id = sanitize_string(&p.message_id, 64);
        let room = current_room(client)?;
        let _gate = room.sync_gate.lock().await;
        let mut inner = room.inner.write();
        let user_id = inner
            .seat_of(client)
            .ok_or_else(|| error("not_in_room", "You are not in a room"))?
            .id
            .clone();
        let msg = inner
            .chat
            .messages
            .iter_mut()
            .find(|m| m.message_id == msg_id && !m.deleted)
            .ok_or_else(|| error("message_not_found", "Message not found"))?;
        if p.add {
            if let Some((_, users)) = msg.reactions.iter_mut().find(|(e, _)| e == &emoji) {
                if !users.contains(&user_id) {
                    users.push(user_id.clone());
                }
            } else {
                if msg.reactions.len() >= MAX_REACTIONS_PER_MESSAGE {
                    return Err(error("too_many_reactions", "Too many reactions on this message"));
                }
                msg.reactions.push((emoji.clone(), vec![user_id.clone()]));
            }
        } else if let Some(idx) = msg.reactions.iter().position(|(e, _)| e == &emoji) {
            msg.reactions[idx].1.retain(|u| u != &user_id);
            if msg.reactions[idx].1.is_empty() {
                msg.reactions.remove(idx);
            }
        }
        broadcast(
            chat_listeners(&inner),
            MSG_TYPE_CHAT_REACTION_EVENT,
            &pb::ChatReactionEventPayload {
                message_id: msg_id,
                emoji,
                user_id,
                add: p.add,
            },
        );
        Ok(())
    }

    pub(crate) async fn chat_delete(
        &self,
        client: &Arc<Client>,
        request: &DecodedRequest,
    ) -> AppResult {
        let p: pb::ChatDeletePayload = decode(request, "Invalid delete message payload")?;
        let msg_id = sanitize_string(&p.message_id, 64);
        let room = current_room(client)?;
        let _gate = room.sync_gate.lock().await;
        let mut inner = room.inner.write();
        let actor_id = inner
            .seat_of(client)
            .ok_or_else(|| error("not_in_room", "You are not in a room"))?
            .id
            .clone();
        let is_host = actor_id == inner.host_id;
        let media_id = {
            let msg = inner
                .chat
                .messages
                .iter_mut()
                .find(|m| m.message_id == msg_id && !m.deleted)
                .ok_or_else(|| error("message_not_found", "Message not found"))?;
            if msg.user_id != actor_id && !is_host {
                return Err(error("forbidden", "Only the sender or host can delete this message"));
            }
            msg.deleted = true;
            msg.text.clear();
            msg.gif_url.clear();
            msg.reactions.clear();
            std::mem::take(&mut msg.media_id)
        };
        if !media_id.is_empty() {
            self.delete_media_file(&room.code, &mut inner, &media_id);
        }
        broadcast(
            chat_listeners(&inner),
            MSG_TYPE_CHAT_DELETED,
            &pb::ChatDeletedPayload {
                message_id: msg_id,
                deleted_by: actor_id,
            },
        );
        Ok(())
    }

    pub(crate) async fn chat_mute(
        &self,
        client: &Arc<Client>,
        request: &DecodedRequest,
    ) -> AppResult {
        let p: pb::ChatMutePayload = decode(request, "Invalid mute payload")?;
        let room = current_room(client)?;
        let _gate = room.sync_gate.lock().await;
        let mut inner = room.inner.write();
        require_host(&inner, client, "Only the host can mute users in chat")?;
        if p.user_id == inner.host_id {
            return Err(error("cannot_mute_self", "You cannot mute yourself"));
        }
        let target_exists = inner.members.iter().any(|m: &Member| m.id == p.user_id);
        if !target_exists {
            return Err(error("user_not_found", "User not found in room"));
        }
        if p.muted {
            inner.chat.muted_users.insert(p.user_id.clone());
        } else {
            inner.chat.muted_users.remove(&p.user_id);
        }
        let payload = pb::ChatModerationPayload {
            chat_enabled: inner.chat.enabled,
            muted_user_ids: inner.chat.muted_list(),
            target_user_id: p.user_id,
            muted: p.muted,
            by_user_id: inner.host_id.clone(),
        };
        broadcast(chat_listeners(&inner), MSG_TYPE_CHAT_MODERATION, &payload);
        Ok(())
    }

    pub(crate) async fn chat_toggle(
        &self,
        client: &Arc<Client>,
        request: &DecodedRequest,
    ) -> AppResult {
        let p: pb::ChatTogglePayload = decode(request, "Invalid chat toggle payload")?;
        let room = current_room(client)?;
        let _gate = room.sync_gate.lock().await;
        let mut inner = room.inner.write();
        require_host(&inner, client, "Only the host can toggle room chat")?;
        inner.chat.enabled = p.enabled;
        let payload = pb::ChatModerationPayload {
            chat_enabled: inner.chat.enabled,
            muted_user_ids: inner.chat.muted_list(),
            target_user_id: String::new(),
            muted: false,
            by_user_id: inner.host_id.clone(),
        };
        broadcast(chat_listeners(&inner), MSG_TYPE_CHAT_MODERATION, &payload);
        Ok(())
    }

    pub(crate) async fn floating_reaction(
        &self,
        client: &Arc<Client>,
        request: &DecodedRequest,
    ) -> AppResult {
        let p: pb::FloatingReactionPayload = decode(request, "Invalid floating reaction payload")?;
        let emoji = sanitize_emoji(&p.emoji)
            .ok_or_else(|| error("invalid_emoji", "Invalid emoji"))?;
        let room = current_room(client)?;
        let _gate = room.sync_gate.lock().await;
        let mut inner = room.inner.write();
        let member = inner
            .seat_of(client)
            .ok_or_else(|| error("not_in_room", "You are not in a room"))?;
        let user_id = member.id.clone();
        let username = member.username.clone();
        if !inner.chat.check_floating_rate(&user_id) {
            return Ok(());
        }
        let track_id = sanitize_string(&p.track_id, MAX_TRACK_ID_LENGTH);
        broadcast(
            chat_listeners(&inner),
            MSG_TYPE_FLOATING_REACTION_EVENT,
            &pb::FloatingReactionEventPayload {
                emoji,
                user_id,
                username,
                track_id,
                timestamp_ms: self.now_ms(),
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gif_url_allowlist_requires_https_and_allowed_domain() {
        let allowed = vec!["klipy.com".into(), "giphy.com".into()];
        assert!(is_allowed_gif_url("https://static.klipy.com/a/b.gif", &allowed));
        assert!(is_allowed_gif_url("https://media2.giphy.com/media/123/giphy.gif", &allowed));
        assert!(!is_allowed_gif_url("http://static.klipy.com/a/b.gif", &allowed));
        assert!(!is_allowed_gif_url("https://evil.com/klipy.com.gif", &allowed));
        assert!(!is_allowed_gif_url("https://notklipy.com/a.gif", &allowed));
    }

    #[test]
    fn emoji_sanitizer_rejects_whitespace_and_oversized_inputs() {
        assert_eq!(sanitize_emoji("🔥").as_deref(), Some("🔥"));
        assert_eq!(sanitize_emoji("  🎧  ").as_deref(), Some("🎧"));
        assert!(sanitize_emoji("").is_none());
        assert!(sanitize_emoji("hi there").is_none());
        assert!(sanitize_emoji(&"a".repeat(40)).is_none());
    }
}
