"""Private forum history and profile-bound topic writes using the Telegram client."""
from __future__ import annotations

import asyncio
from base64 import b64decode
from binascii import Error as Base64Error
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from urllib.parse import unquote

from bridge.errors import BridgeError
from .telegram_management import (
    MANAGEMENT_COMMIT, MANAGEMENT_EDIT_PHOTO, MANAGEMENT_PREVIEW, MANAGEMENT_READS, TelegramManagement,
)
from bridge.validation import bool_value, bounded_int, bounded_text, entity_ref
from ops.runtime_write_reliability import RollbackSafeReliableWriteStoreProxy
from ops.structured_safe_write import StructuredSafePersistentWriteStore
from ops.telegram_write_adapter import TelegramContractError, _message_id


ROOT = "/api/v1"
IMPORT_FILE = f"{ROOT}/files/import"
IMPORT_FAILURE = f"{ROOT}/files/import/report"
_IMPORT_FAILURE_CODES = frozenset({
    "attachment_reference_missing", "attachment_url_forbidden", "attachment_url_unavailable",
    "attachment_bytes_unavailable", "attachment_integrity_failed", "attachment_transfer_failed",
})
RESOLVE_ACTION_CHAT = f"{ROOT}/personal/resolve-action-chat"
TRANSCRIBE_AUDIO = f"{ROOT}/messages/transcribe"
READS = frozenset((f"{ROOT}/forums/topics", f"{ROOT}/forums/history", f"{ROOT}/messages/unread",
                   f"{ROOT}/messages/get", f"{ROOT}/personal/history", f"{ROOT}/personal/get",
                   RESOLVE_ACTION_CHAT, TRANSCRIBE_AUDIO, IMPORT_FAILURE)) | MANAGEMENT_READS.keys()
WRITES = {
    f"{ROOT}/forums/send/preview": ("SEND", True),
    f"{ROOT}/forums/send/commit": ("SEND", False),
    f"{ROOT}/messages/forward-advanced/preview": ("FORWARD", True),
    f"{ROOT}/messages/forward-advanced/commit": ("FORWARD", False),
    f"{ROOT}/messages/delete/preview": ("DELETE", True),
    f"{ROOT}/messages/delete/commit": ("DELETE", False),
}
ROUTES = READS | WRITES.keys() | {IMPORT_FILE, MANAGEMENT_PREVIEW, MANAGEMENT_COMMIT, MANAGEMENT_EDIT_PHOTO}
_MATCH_TARGET = re.compile(r"(-?\d+)/([0-9]+)/([01])(?:/([0-9]+))?")
_DELETE_MAX = 5000
_DELETE_BATCH = 100
_SAVED = {"me", "saved", "saved messages", "збережені", "збережене", "обране"}


def _own_saved_message(row, owner_id):
    from telethon.tl.types import Message, PeerUser
    peer = getattr(row, "peer_id", None)
    saved_peer = getattr(row, "saved_peer_id", None)
    return (isinstance(row, Message) and isinstance(peer, PeerUser) and peer.user_id == owner_id
            and row.sender_id == owner_id and row.fwd_from is None
            and (saved_peer is None or isinstance(saved_peer, PeerUser) and saved_peer.user_id == owner_id)
            and row.via_bot_id is None
            and getattr(row, "via_business_bot_id", None) is None)


async def _history_page(messages, *, limit, include, scan_limit=None):
    items = []
    tail = None
    scanned = 0
    scan_limit = scan_limit if scan_limit is not None else limit * 3 + 1
    async for item in messages:
        tail = item.id
        scanned += 1
        if include(item):
            if len(items) == limit:
                return items, items[-1].id
            items.append(item)
    return items, tail if scanned == scan_limit else None


def _scan_limit(limit, voice_only):
    return max(100, limit * 5 + 1) if voice_only else limit * 3 + 1


def _topic_id(body, *, required=True):
    value = body.get("topic_id")
    if value is None and not required:
        return None
    if type(value) is not int or not 1 <= value <= 2**31 - 1:
        raise BridgeError("Use an exact Telegram topic ID", code="invalid_topic_id")
    return value


async def _topic_request(client, entity, *, by_id=None, **kwargs):
    from telethon.tl.functions import channels, messages
    name = "GetForumTopicsByIDRequest" if by_id is not None else "GetForumTopicsRequest"
    if by_id is not None:
        kwargs = {"topics": [by_id]}
    request = getattr(messages, name, None)
    if request is not None:
        return await client(request(peer=entity, **kwargs))
    return await client(getattr(channels, name)(channel=entity, **kwargs))


def _topic_info(topic, candidates=()):
    marker = int(getattr(topic, "read_inbox_max_id", 0) or 0)
    unread = max(0, int(getattr(topic, "unread_count", 0) or 0))
    # Telegram can return zero even when a fetched incoming message is past its read marker.
    lower_bound = 0 if unread else sum(
        row.id > marker and not getattr(row, "out", False) and isinstance(getattr(row, "message", None), str)
        for row in candidates
    )
    return {"id": topic.id, "title": topic.title, "unread": unread or lower_bound,
            "unread_is_lower_bound": lower_bound > 0,
            "last_message_id": int(getattr(topic, "top_message", 0) or 0),
            "read_inbox_max_id": marker,
            "closed": bool(getattr(topic, "closed", False)), "hidden": bool(getattr(topic, "hidden", False))}


async def _exact_topic(client, entity, topic_id, *, writing=False):
    if not getattr(entity, "forum", False):
        raise BridgeError("This group has no forum topics", status=400, code="telegram_chat_has_no_topics")
    reply = await _topic_request(client, entity, by_id=topic_id)
    topic = next((row for row in reply.topics if row.id == topic_id and hasattr(row, "title")), None)
    if topic is None:
        raise BridgeError("Topic not found in this group", status=404, code="telegram_topic_not_found")
    if writing and (getattr(topic, "closed", False) or getattr(topic, "hidden", False)):
        raise BridgeError("The topic is closed or hidden", status=409, code="telegram_topic_not_writable")
    return topic


def _marked_id(entity):
    from telethon.utils import get_peer_id
    return str(get_peer_id(entity))


def _belongs_to_topic(message, topic_id):
    conventional = getattr(message, "reply_to", None)
    top_id = getattr(conventional, "reply_to_top_id", None)
    reply_id = getattr(conventional, "reply_to_msg_id", None)
    if topic_id == 1:
        return top_id in (None, 1) and (not getattr(conventional, "forum_topic", False) or reply_id == 1)
    return top_id == topic_id or (top_id is None and reply_id == topic_id) or message.id == topic_id


def _message_matches(row, entity, message_id, topic_id):
    from telethon.tl.types import Message
    return (isinstance(row, Message) and row.id == message_id and row.peer_id is not None
            and _marked_id(row.peer_id) == _marked_id(entity)
            and (topic_id is None or _belongs_to_topic(row, topic_id)))


async def _deletion_target(client, entity, message_id, topic_id, scope):
    _check_delete_scope(entity, scope)
    topic = await _exact_topic(client, entity, topic_id) if topic_id is not None else None
    row = await client.get_messages(entity, ids=message_id)
    fingerprint = _deletion_fingerprint(entity, row, message_id, topic_id)
    return row, topic, fingerprint


def _check_delete_scope(entity, scope):
    from telethon.tl.types import User

    if scope == "for_me" and not isinstance(entity, User):
        raise BridgeError("Deleting only for yourself is available in personal chats. Nothing was deleted.",
                          status=409, code="delete_self_unavailable")


def _deletion_fingerprint(entity, row, message_id, topic_id):
    from telethon.tl.types import Channel, ChannelForbidden
    if not _message_matches(row, entity, message_id, topic_id):
        raise BridgeError("Message not found in the selected chat or topic", status=404, code="delete_target_not_found")
    if isinstance(entity, ChannelForbidden) or (isinstance(entity, Channel) and not (row.out or entity.creator or
            getattr(entity.admin_rights, "delete_messages", False))):
        raise BridgeError("This Telegram profile cannot delete that message for everyone", status=409, code="delete_forbidden")
    material = [row.id, str(row.date), str(row.edit_date), row.message]
    return hashlib.sha256(json.dumps(material, ensure_ascii=False).encode()).hexdigest()


def _delete_batches(ids):
    for start in range(0, len(ids), _DELETE_BATCH):
        yield ids[start:start + _DELETE_BATCH]


async def _bulk_delete_snapshot(client, entity, topic_id, ids):
    rows = {}
    for batch in _delete_batches(ids):
        fetched = await client.get_messages(entity, ids=batch)
        if len(fetched) != len(batch):
            raise BridgeError("Telegram returned an incomplete message list", status=502, code="telegram_invalid_receipt")
        rows.update((row.id, row) for row in fetched if row is not None)
    return _bulk_delete_fingerprint(entity, topic_id, ids, rows), rows


def _bulk_delete_fingerprint(entity, topic_id, ids, rows):
    fingerprint = hashlib.sha256()
    for mid in ids:
        row = rows.get(mid)
        digest = _deletion_fingerprint(entity, row, mid, topic_id)
        fingerprint.update(digest.encode('ascii'))
    return fingerprint.hexdigest()


def _del_time(value):
    if not isinstance(value, str) or len(value) > 40:
        raise BridgeError("Specify both timestamps with a time zone", code="invalid_delete_window")
    try:
        result = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if result.tzinfo is None or result.microsecond:
            raise ValueError
    except ValueError:
        raise BridgeError("Specify both timestamps with a time zone and whole seconds", code="invalid_delete_window") from None
    return result


async def _resolve_exact(client, chat, *, forum=False):
    lowered = chat.strip().casefold()
    if lowered in _SAVED and not forum:
        return await client.get_me()
    if lowered.startswith(("@", "https://t.me/")):
        username = lowered.removeprefix("https://t.me/").removeprefix("@")
        if not re.fullmatch(r"[a-z][a-z0-9_]{3,31}", username):
            raise BridgeError("Use an exact Telegram username or chat ID", code="invalid_chat_selector")
        try:
            target = await client.get_entity("@" + username)
        except ValueError:
            raise BridgeError("Telegram chat not found", status=404, code="chat_not_found") from None
        if forum and not getattr(target, "forum", False):
            raise BridgeError("This group has no forum topics", code="telegram_chat_has_no_topics")
        return target
    numeric = re.fullmatch(r"-?\d+", lowered) is not None
    if numeric and lowered.startswith("-"):
        try:
            entity = await client.get_entity(int(lowered))
            if _marked_id(entity) == lowered and (not forum or getattr(entity, "forum", False)):
                return entity
        except ValueError:
            pass
    matches = []
    async for dialog in client.iter_dialogs(limit=None):
        candidate = dialog.entity
        if forum and not getattr(candidate, "forum", False):
            continue
        if numeric:
            matched = lowered in {_marked_id(candidate), str(candidate.id)}
        else:
            matched = " ".join(dialog.name.casefold().split()) == " ".join(lowered.split())
        if matched:
            matches.append(candidate)
            if len(matches) == 2:
                break
    if len(matches) != 1:
        raise BridgeError("Specify the exact Telegram chat", status=409 if matches else 404,
                          code="telegram_chat_ambiguous" if matches else "chat_not_found")
    return matches[0]


async def _native_transcription(client, entity, message_id, *, wait):
    from telethon import events
    from telethon.errors import RPCError
    from telethon.tl.functions.messages import TranscribeAudioRequest
    from telethon.tl.types import UpdateTranscribedAudio

    peer_id = _marked_id(entity)
    updates = asyncio.Queue(maxsize=8)

    async def receive(update):
        if update.msg_id == message_id and _marked_id(update.peer) == peer_id:
            if updates.full():
                updates.get_nowait()
            updates.put_nowait(update)

    if wait:
        client.add_event_handler(receive, events.Raw(UpdateTranscribedAudio))
    try:
        try:
            initial = await client(TranscribeAudioRequest(entity, message_id))
        except RPCError as error:
            errors = {
                "PremiumAccountRequiredError": "telegram_transcription_premium_required",
                "MsgVoiceMissingError": "telegram_voice_missing",
                "MsgVoiceTooLongError": "telegram_voice_too_long",
                "MsgIdInvalidError": "telegram_message_not_found",
                "TranscriptionFailedError": "telegram_transcription_failed",
            }
            code = errors.get(type(error).__name__)
            if code is None:
                raise
            raise BridgeError("Telegram could not transcribe this message", status=409, code=code) from None
        latest = initial
        if wait and initial.pending:
            try:
                async with asyncio.timeout(wait):
                    while latest.pending:
                        update = await updates.get()
                        if update.transcription_id == initial.transcription_id:
                            latest = update
            except TimeoutError:
                pass
        return {"message_id": message_id, "transcription_id": str(initial.transcription_id),
                "pending": bool(latest.pending), "text": latest.text,
                "trial_remaining": getattr(initial, "trial_remains_num", None),
                "trial_resets_at": (date.isoformat() if (date := getattr(initial, "trial_remains_until_date", None)) else None)}
    finally:
        if wait:
            client.remove_event_handler(receive)


class TelegramForums:
    def __init__(self, app):
        self.app = app
        self.read = app.read_app
        self.writer = app.write_adapter
        directory = self.read.config.private_root / "state"
        self.writes = RollbackSafeReliableWriteStoreProxy(StructuredSafePersistentWriteStore(directory / "forum-actions.sqlite3"))
        self.writes.recover_on_startup()
        self.deletions = RollbackSafeReliableWriteStoreProxy(StructuredSafePersistentWriteStore(directory / "delete-actions.sqlite3"))
        self.deletions.recover_on_startup()
        self.management = TelegramManagement(app, _resolve_exact, _exact_topic)

    def __call__(self, env, start):
        path = env.get("PATH_INFO")
        if env.get("REQUEST_METHOD") != "POST" or path not in ROUTES:
            return self.app(env, start)
        request_id = self.read._request_id()
        try:
            if path in READS:
                self.read._require_auth_and_rate(env)
                body = self.read._read_json(env)
                handler = getattr(self.management, MANAGEMENT_READS[path]) if path in MANAGEMENT_READS else {
                    f"{ROOT}/forums/topics": self._topics, f"{ROOT}/forums/history": self._history,
                    f"{ROOT}/messages/unread": self._unread, f"{ROOT}/messages/get": self._message,
                    f"{ROOT}/personal/history": self._personal_history, f"{ROOT}/personal/get": self._personal_message,
                    RESOLVE_ACTION_CHAT: self._resolve_action_chat, TRANSCRIBE_AUDIO: self._transcribe,
                    IMPORT_FAILURE: self._report_import_failure}[path]
                data = handler(body)
            else:
                context = self.app._require_write_auth(env)
                self.app._write_limiter.consume(context.actor_sha256, path)
                if path == IMPORT_FILE:
                    data = self._import_file(env)
                else:
                    body = self.read._read_json(env)
                    if path == MANAGEMENT_PREVIEW:
                        data = self.management.preview(body)
                    elif path == MANAGEMENT_COMMIT:
                        data = self.management.commit(body)
                    elif path == MANAGEMENT_EDIT_PHOTO:
                        data = self.management.edit_photo(body)
                    else:
                        action, preview = WRITES[path]
                        data = self._preview(action, body) if preview else self._commit(action, body)
            return self.read._respond(start, 200, {"ok": True, "request_id": request_id, "data": data})
        except BridgeError as exc:
            return self.read._error(start, exc, request_id)
        except Exception as exc:
            return self.app._write_error(start, exc, request_id)

    def _resolve_action_chat(self, body):
        self.read._only(body, {"chat"})
        chat = entity_ref(body.get("chat"))
        backend = self.read.backend

        async def resolve():
            async with backend._client_session() as client:
                if chat.startswith("@") or re.fullmatch(r"-?\d+", chat):
                    target = await backend._resolve(client, chat)
                else:
                    target = await _resolve_exact(client, chat)
                marked = _marked_id(target)
                if marked.isdecimal() and int(marked) == (await client.get_me()).id:
                    return {"chat": "me"}
                return {"chat": marked}

        return backend._run(resolve())

    def _import_file(self, env):
        self.read._ensure_storage()
        length, source, name, mime = self._attachment_source(env)
        if not isinstance(name, str) or not 1 <= len(name) <= 180 or any(ord(ch) < 32 or ch in "/\\" for ch in name):
            raise BridgeError("Attachment name is invalid", code="invalid_attachment_name")
        if not isinstance(mime, str) or len(mime) > 140 or re.fullmatch(r"[A-Za-z0-9.+_-]+/[A-Za-z0-9.+_-]+", mime) is None:
            mime = "application/octet-stream"
        files = self.read.files
        checksum = hashlib.sha256()
        handle = NamedTemporaryFile(dir=files.root, prefix="attachment-", delete=False)
        path = Path(handle.name)
        registered = False
        try:
            with handle:
                remaining = length
                while remaining:
                    chunk = source.read(min(remaining, 128 * 1024))
                    if not chunk:
                        raise BridgeError("Attachment ended prematurely", status=400, code="incomplete_attachment")
                    handle.write(chunk)
                    checksum.update(chunk)
                    remaining -= len(chunk)
            origin = "dl_" + hashlib.sha256(
                b"chatgpt-attachment\x00" + checksum.digest() + name.encode() + b"\x00" + mime.encode()
            ).hexdigest()
            existing = files.get_by_origin(origin)
            if existing is not None:
                return existing.public_metadata()
            try:
                record = files.add(path, name=name, mime_type=mime, origin_key=origin)
            except BridgeError as exc:
                existing = files.get_by_origin(origin) if exc.code == "file_registry_collision" else None
                if existing is not None:
                    return existing.public_metadata()
                raise
            registered = True
            return record.public_metadata()
        finally:
            if not registered:
                path.unlink(missing_ok=True)

    def _report_import_failure(self, body):
        self.read._only(body, {"code"})
        code = body.get("code")
        if not isinstance(code, str) or code not in _IMPORT_FAILURE_CODES:
            raise BridgeError("Unknown attachment failure code", code="invalid_attachment_report")
        raise BridgeError("ChatGPT could not provide the attachment bytes", code=code)

    @staticmethod
    def _attachment_source(env):
        maximum = 20 * 1024 * 1024
        size_error = BridgeError("Attachment must be between one byte and 20 MB", status=413, code="attachment_size_limit")
        try:
            length = int(env.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise size_error from None
        source = env["wsgi.input"]
        kind = env.get("CONTENT_TYPE", "").partition(";")[0].strip().lower()
        if kind == "application/octet-stream":
            if not 1 <= length <= maximum:
                raise size_error
            return (length, source, unquote(env.get("HTTP_X_BRIDGE_NAME", "attachment"), errors="strict"),
                    env.get("HTTP_X_BRIDGE_MIME_TYPE", "application/octet-stream"))
        if kind != "application/json":
            raise BridgeError("Unsupported attachment content type", status=415, code="invalid_attachment_type")
        if not 1 <= length <= 4 * ((maximum + 2) // 3) + 4096:
            raise size_error
        try:
            raw = source.read(length)
            if len(raw) != length:
                raise ValueError
            value = json.loads(raw)
            if not isinstance(value, dict) or set(value) != {"name", "mime_type", "content_base64"}:
                raise ValueError
            content = value["content_base64"]
            if not isinstance(content, str) or len(content) > 4 * ((maximum + 2) // 3):
                raise ValueError
            binary = b64decode(content, validate=True)
        except (ValueError, Base64Error, RecursionError):
            raise BridgeError("Attachment payload is invalid", code="invalid_attachment_data") from None
        if not 1 <= len(binary) <= maximum:
            raise size_error
        return len(binary), io.BytesIO(binary), value["name"], value["mime_type"]

    def _topics(self, body):
        self.read._only(body, {"chat", "query", "unread_only", "limit", "cursor"})
        chat = entity_ref(body.get("chat"))
        query = bounded_text(body.get("query"), field="query", maximum=128)
        unread_only = bool_value(body.get("unread_only"), field="unread_only")
        limit = bounded_int(body.get("limit"), field="limit", default=30, minimum=1, maximum=100)
        cursor = bounded_text(body.get("cursor"), field="cursor", maximum=100)
        backend = self.read.backend

        async def find():
            async with backend._client_session() as client:
                entity = await _resolve_exact(client, chat, forum=True)
                if not getattr(entity, "forum", False):
                    raise BridgeError("This group has no forum topics", status=400, code="telegram_chat_has_no_topics")
                signature = backend._cursor_signature("forums", _marked_id(entity), query, str(unread_only))
                date, last, topic, scanned = 0, 0, 0, 0
                if cursor:
                    match = re.fullmatch(r"([a-f0-9]{24}):(\d{1,10}):(\d{1,10}):(\d{1,10}):(\d{1,7})", cursor)
                    if match is None or match[1] != signature:
                        raise BridgeError("Invalid topic cursor", code="invalid_cursor")
                    date, last, topic, scanned = map(int, match.groups()[1:])
                items = []
                more = True
                for _ in range(5):
                    response = await _topic_request(client, entity, q=query or None,
                        offset_date=datetime.fromtimestamp(date, tz=timezone.utc) if date else None,
                        offset_id=last, offset_topic=topic, limit=limit - len(items))
                    rows = [row for row in response.topics if hasattr(row, "title")]
                    if not rows:
                        more = False
                        break
                    if (rows[-1].id, rows[-1].top_message) == (topic, last):
                        more = False
                        break
                    newest = {message.id: message for message in response.messages}
                    for row in rows:
                        latest = newest.get(row.top_message)
                        item = _topic_info(row, (latest,) if latest is not None else ())
                        if not unread_only or item["unread"]:
                            items.append(item)
                    scanned += len(response.topics)
                    tail = rows[-1]
                    topic, last = tail.id, tail.top_message
                    latest = newest.get(last)
                    date_field = (tail.date if getattr(response, "order_by_create_date", False) else
                                  (getattr(latest, "date", None) or tail.date))
                    date = int(date_field.timestamp()) if date_field else 0
                    more = scanned < response.count
                    if not more or len(items) >= limit:
                        break
                next_page = f"{signature}:{date}:{last}:{topic}:{scanned}" if more else None
                return {"chat": _marked_id(entity), "title": entity.title, "topics": items, "next_cursor": next_page}

        return backend._run(find())

    def _history(self, body):
        self.read._only(body, {"chat", "topic_id", "limit", "before_message_id", "unread_only", "voice_only"})
        chat = entity_ref(body.get("chat"))
        topic_id = _topic_id(body)
        limit = bounded_int(body.get("limit"), field="limit", default=15, minimum=1, maximum=50)
        before = bounded_int(body.get("before_message_id"), field="before_message_id", default=0, minimum=0, maximum=2**31-1)
        unread_only = bool_value(body.get("unread_only"), field="unread_only")
        voice_only = bool_value(body.get("voice_only"), field="voice_only")
        scan_limit = _scan_limit(limit, voice_only)
        backend = self.read.backend

        async def find():
            async with backend._client_session() as client:
                entity = await _resolve_exact(client, chat, forum=True)
                topic = await _exact_topic(client, entity, topic_id)
                chat_id = _marked_id(entity)
                marker = (getattr(topic, "read_inbox_max_id", 0) or 0) if unread_only else 0
                options = {"offset_id": before, "min_id": marker, "limit": scan_limit}
                if topic_id != 1:
                    options["reply_to"] = topic_id
                messages, next_id = await _history_page(
                    client.iter_messages(entity, **options), limit=limit, scan_limit=scan_limit,
                    include=lambda row: (topic_id != 1 or _belongs_to_topic(row, 1))
                    and (not unread_only or (row.id > marker and not row.out))
                    and (not voice_only or bool(getattr(row, "voice", None))),
                )
                records = [await backend._message_record(row, chat_id) for row in messages]
                return {"chat": chat_id, "topic": _topic_info(topic, messages),
                        "messages": [record.to_dict(include_text=True) for record in records],
                        "next_before_message_id": next_id}

        return backend._run(find())

    def _unread(self, body):
        from telethon.tl.functions.messages import GetPeerDialogsRequest
        from telethon.tl.types import InputDialogPeer
        from telethon.utils import get_input_peer

        self.read._only(body, {"chat", "limit", "before_message_id", "voice_only"})
        chat = entity_ref(body.get("chat"))
        limit = bounded_int(body.get("limit"), field="limit", default=15, minimum=1, maximum=50)
        before = bounded_int(body.get("before_message_id"), field="before_message_id", default=0, minimum=0, maximum=2**31-1)
        voice_only = bool_value(body.get("voice_only"), field="voice_only")
        scan_limit = _scan_limit(limit, voice_only)
        backend = self.read.backend

        async def find():
            async with backend._client_session() as client:
                entity = await _resolve_exact(client, chat)
                if getattr(entity, "forum", False):
                    raise BridgeError("List forum topics for unread counts", status=400, code="telegram_forum_requires_topic")
                result = await client(GetPeerDialogsRequest(peers=[InputDialogPeer(get_input_peer(entity))]))
                dialog = next((row for row in result.dialogs if hasattr(row, "read_inbox_max_id")), None)
                if dialog is None:
                    raise BridgeError("Telegram did not return read position", status=404, code="telegram_dialog_not_found")
                marker = dialog.read_inbox_max_id
                chat_id = _marked_id(entity)
                unread, next_id = await _history_page(
                    client.iter_messages(entity, offset_id=before, min_id=marker, limit=scan_limit),
                    limit=limit, scan_limit=scan_limit,
                    include=lambda row: row.id > marker and not row.out
                    and (not voice_only or bool(getattr(row, "voice", None))),
                )
                records = [await backend._message_record(row, chat_id) for row in unread]
                return {"chat": chat_id, "unread": dialog.unread_count,
                        "messages": [record.to_dict(include_text=True) for record in records], "next_before_message_id": next_id}

        return backend._run(find())

    def _message(self, body):
        self.read._only(body, {"chat", "topic_id", "message_id"})
        chat = entity_ref(body.get("chat"))
        topic_id = _topic_id(body, required=False)
        identifier = bounded_int(body.get("message_id", 0), field="message_id", default=0, minimum=1, maximum=2**31-1)
        if not identifier:
            raise BridgeError("Use an exact message ID", code="invalid_message_id")
        backend = self.read.backend

        async def find():
            async with backend._client_session() as client:
                entity = await _resolve_exact(client, chat, forum=topic_id is not None)
                topic = await _exact_topic(client, entity, topic_id) if topic_id is not None else None
                row = await client.get_messages(entity, ids=identifier)
                if not _message_matches(row, entity, identifier, topic_id):
                    raise BridgeError("Message not found in the requested chat or topic", status=404,
                                      code="telegram_message_not_found")
                chat_id = _marked_id(entity)
                item = await backend._message_record(row, chat_id)
                return {"chat": chat_id, "topic": _topic_info(topic) if topic else None,
                        "message": item.to_dict(include_text=True)}

        return backend._run(find())

    def _transcribe(self, body):
        self.read._only(body, {"chat", "topic_id", "message_ids", "wait_seconds"})
        chat = entity_ref(body.get("chat"))
        topic_id = _topic_id(body, required=False)
        wait = bounded_int(body.get("wait_seconds"), field="wait_seconds", default=0, minimum=0, maximum=8)
        ids = body.get("message_ids")
        if (not isinstance(ids, list) or not 1 <= len(ids) <= 8 or len(set(
                mid for mid in ids if type(mid) is int and 1 <= mid <= 2**31 - 1)) != len(ids)):
            raise BridgeError("Use up to eight distinct Telegram message IDs", code="invalid_message_ids")
        backend = self.read.backend
        if wait and len(ids) != 1:
            raise BridgeError("Waiting is available for one voice message at a time", code="invalid_transcription_wait")

        async def transcribe():
            async with backend._client_session() as client:
                entity = await _resolve_exact(client, chat, forum=topic_id is not None)
                if topic_id is not None:
                    await _exact_topic(client, entity, topic_id)
                owner = await client.get_me()
                rows = await client.get_messages(entity, ids=ids)
                by_id = {row.id: row for row in rows if row is not None}
                transcripts = []
                for message_id in sorted(ids):
                    row = by_id.get(message_id)
                    if not _message_matches(row, entity, message_id, topic_id):
                        transcripts.append({"message_id": message_id, "error_code": "telegram_message_not_found"})
                    elif not (row.voice or row.video_note):
                        transcripts.append({"message_id": message_id, "error_code": "telegram_voice_missing"})
                    else:
                        try:
                            transcripts.append(await _native_transcription(client, entity, message_id, wait=wait))
                        except BridgeError as error:
                            transcripts.append({"message_id": message_id, "error_code": error.code})
                return {"chat": _marked_id(entity), "topic_id": topic_id, "premium": bool(getattr(owner, "premium", False)),
                        "transcripts": transcripts}

        return backend._run(transcribe())

    def _personal_history(self, body):
        self.read._only(body, {"limit", "cursor"})
        limit = bounded_int(body.get("limit"), field="limit", default=15, minimum=1, maximum=50)
        cursor = body.get("cursor")
        if cursor is not None and (not isinstance(cursor, str) or not re.fullmatch(r"[1-9]\d{0,9}", cursor)
                                   or int(cursor) > 2**31 - 1):
            raise BridgeError("Invalid saved-message cursor", code="invalid_cursor")
        backend = self.read.backend

        async def find():
            async with backend._client_session() as client:
                user = await client.get_me()
                scan = _scan_limit(limit, False)
                messages, next_id = await _history_page(
                    client.iter_messages("me", offset_id=int(cursor or 0), limit=scan),
                    limit=limit, scan_limit=scan, include=lambda row: _own_saved_message(row, user.id),
                )
                result = [await backend._message_record(row, str(user.id)) for row in messages]
                return {"items": [row.to_dict(include_text=True) for row in result],
                        "next_cursor": str(next_id) if next_id is not None else None}

        return backend._run(find())

    def _personal_message(self, body):
        self.read._only(body, {"message_id"})
        identifier = bounded_int(body.get("message_id"), field="message_id", default=0, minimum=1, maximum=2**31-1)
        if not identifier:
            raise BridgeError("Use an exact message ID", code="invalid_message_id")
        backend = self.read.backend

        async def find():
            async with backend._client_session() as client:
                user = await client.get_me()
                row = await client.get_messages("me", ids=identifier)
                if not _own_saved_message(row, user.id):
                    raise BridgeError("Only your own original notes are available", status=404,
                                      code="telegram_personal_note_not_found")
                record = await backend._message_record(row, str(user.id))
                return {"chat": str(user.id), "message": record.to_dict(include_text=True), "topic": None}

        return backend._run(find())

    def _preview(self, action, body):
        if self.writer is None:
            raise BridgeError("Telegram profile is disconnected", status=503, code="telegram_writer_unconfigured")
        if action == "DELETE":
            return self._preview_delete(body)
        backend = self.read.backend
        if action == "SEND":
            self.read._only(body, {"chat", "topic_id", "text", "reply_to_message_id"})
            target = entity_ref(body.get("chat"))
            topic = _topic_id(body)
            text = bounded_text(body.get("text"), field="text", maximum=4096, allow_empty=False)
            source = None
            drop_author = False
            reply_to = bounded_int(body.get("reply_to_message_id"), field="reply_to_message_id", default=0, minimum=0, maximum=2**31-1)
        else:
            self.read._only(body, {"from_chat", "to_chat", "message_ids", "topic_id", "drop_author"})
            target = entity_ref(body.get("to_chat"), field="to_chat")
            topic = _topic_id(body, required=False)
            source = entity_ref(body.get("from_chat"), field="from_chat")
            drop_author = bool_value(body.get("drop_author"), field="drop_author")
            ids = body.get("message_ids")
            reply_to = 0
            if (not isinstance(ids, list) or not 1 <= len(ids) <= 100 or
                    any(type(item) is not int or not 1 <= item <= 2**31-1 for item in ids) or len(set(ids)) != len(ids)):
                raise BridgeError("Use distinct Telegram message IDs", code="invalid_message_ids")

        async def resolve():
            async with backend._client_session() as client:
                entity = await _resolve_exact(client, target, forum=topic is not None)
                topic_info = _topic_info(await _exact_topic(client, entity, topic, writing=True)) if topic else None
                if reply_to:
                    quoted = await client.get_messages(entity, ids=reply_to)
                    if quoted is None or not _belongs_to_topic(quoted, topic):
                        raise BridgeError("Message is outside the selected topic", status=409, code="telegram_topic_reply_mismatch")
                from_id = _marked_id(await _resolve_exact(client, source)) if source else None
                return _marked_id(entity), topic_info, from_id

        marked, info, from_id = backend._run(resolve())
        target_ref = f"{marked}/{topic or 0}/{int(drop_author)}/{reply_to}"
        if action == "SEND":
            payload = {"target": target_ref, "text": text}
            visible = {"chat": marked, "topic": info, "text": text, "reply_to_message_id": reply_to or None}
        else:
            payload = {"target": target_ref, "source": from_id, "message_ids": ids}
            visible = {"from_chat": from_id, "to_chat": marked, "topic": info, "message_ids": ids, "drop_author": drop_author}
        preview = self.writes.create_preview(action, payload)
        return {"preview_token": preview.token, "preview_id": preview.preview_id, "action": action,
                "expires_at": preview.expires_at, "preview": visible}

    def _preview_delete(self, body):
        self.read._only(body, {"chat", "topic_id", "message_id", "message_ids", "sent_from", "sent_to", "match_text",
                               "exclude_message_ids", "scope"})
        scope = body.get("scope")
        if scope not in ("for_me", "for_everyone"):
            raise BridgeError("Specify whether to delete only for yourself or for everyone", code="delete_scope_required")
        chat = entity_ref(body.get("chat"))
        topic_id = _topic_id(body, required=False)
        if any(key in body for key in ('message_ids', 'sent_from', 'sent_to', 'match_text', 'exclude_message_ids')):
            if 'message_id' in body:
                raise BridgeError("Choose one deletion selector", code="invalid_delete_selector")
            return self._preview_bulk_delete(body, chat, topic_id, scope)
        message_id = bounded_int(body.get("message_id", 0), field="message_id", default=0, minimum=1, maximum=2**31-1)
        if not message_id:
            raise BridgeError("Use an exact message ID", code="invalid_message_id")
        backend = self.read.backend

        async def resolve():
            async with backend._client_session() as client:
                entity = await _resolve_exact(client, chat, forum=topic_id is not None)
                row, topic, fingerprint = await _deletion_target(client, entity, message_id, topic_id, scope)
                return _marked_id(entity), getattr(topic, "title", None), row.message, fingerprint

        marked, title, sentence, fingerprint = backend._run(resolve())
        payload = {"target": marked, "topic_id": topic_id, "message_id": message_id, "scope": scope,
                   "expected_message_sha256": fingerprint}
        preview = self.deletions.create_preview("DELETE", payload)
        visible = {"chat": marked, "topic_id": topic_id, "topic_title": title, "message_id": message_id,
                   "scope": scope, "text_excerpt": sentence[:160] if sentence else None}
        return {"preview_token": preview.token, "preview_id": preview.preview_id, "action": "DELETE",
                "expires_at": preview.expires_at, "preview": visible}

    def _preview_bulk_delete(self, body, chat, topic_id, scope):
        from telethon.tl.types import Message
        from datetime import timedelta

        ids = body.get('message_ids')
        excluded = body.get('exclude_message_ids', [])
        if (not isinstance(excluded, list) or len(excluded) > 2000
                or any(type(mid) is not int or not 1 <= mid <= 2**31 - 1 for mid in excluded)
                or len(excluded) != len(set(excluded))):
            raise BridgeError("Use up to 2000 distinct IDs to exclude", code="invalid_message_ids")
        excluded = set(excluded)
        if 'message_ids' in body:
            if (not isinstance(ids, list) or not 1 <= len(ids) <= 2000
                    or any(type(mid) is not int or not 1 <= mid <= 2**31 - 1 for mid in ids)
                    or len(ids) != len(set(ids)) or any(key in body for key in ('sent_from', 'sent_to', 'match_text'))):
                raise BridgeError("Use up to 2000 distinct message IDs or one time window", code="invalid_message_ids")
            ids = sorted(set(ids) - excluded)
        else:
            start, end = (_del_time(body.get(key)) for key in ('sent_from', 'sent_to'))
            if not start < end or end - start > timedelta(days=31):
                raise BridgeError("Choose a time window no longer than 31 days", code="invalid_delete_window")
            match = body.get('match_text')
            if 'match_text' in body and (not isinstance(match, str) or not 1 <= len(match) <= 4096):
                raise BridgeError("Provide the exact Telegram message text", code="invalid_delete_match")
        backend = self.read.backend

        async def resolve():
            async with backend._client_session() as client:
                entity = await _resolve_exact(client, chat, forum=topic_id is not None)
                _check_delete_scope(entity, scope)
                topic = await _exact_topic(client, entity, topic_id) if topic_id is not None else None
                selected = ids
                if selected is None:
                    rows = {}
                    options = {'reply_to': topic_id} if topic_id not in (None, 1) else {}
                    scanned = 0
                    async for row in client.iter_messages(
                        entity, offset_date=end, limit=20001, wait_time=0, **options
                    ):
                        if row.date and row.date < start:
                            break
                        scanned += 1
                        if scanned > 20000:
                            raise BridgeError("Narrow the time window to cover at most 5000 matches", status=413,
                                              code="delete_selection_too_large")
                        if (isinstance(row, Message) and row.out and row.id not in excluded
                                and row.date and start <= row.date < end
                                and (match is None or row.message == match)
                                and (topic_id is None or _belongs_to_topic(row, topic_id))):
                            if len(rows) == _DELETE_MAX and row.id not in rows:
                                raise BridgeError("Narrow the time window to cover at most 5000 matches", status=413,
                                                  code="delete_selection_too_large")
                            rows[row.id] = row
                    selected = sorted(rows)
                    fingerprint = _bulk_delete_fingerprint(entity, topic_id, selected, rows)
                else:
                    fingerprint, rows = await _bulk_delete_snapshot(client, entity, topic_id, selected)
                if not selected:
                    raise BridgeError("No messages remain after applying the selection and exclusions",
                                      status=404, code="delete_target_not_found")
                return _marked_id(entity), backend._entity_title(entity), topic, selected, fingerprint, rows

        marked, title, topic, selected, fingerprint, rows = backend._run(resolve())
        base = {'target': marked, 'topic_id': topic_id, 'scope': scope}
        if len(selected) == 1:
            mid = selected[0]
            material = [mid, str(rows[mid].date), str(rows[mid].edit_date), rows[mid].message]
            single_hash = hashlib.sha256(json.dumps(material, ensure_ascii=False).encode()).hexdigest()
            payload = {**base, 'message_id': mid, 'expected_message_sha256': single_hash}
        else:
            payload = {**base, 'message_ids': selected, 'expected_batch_sha256': fingerprint}
        preview = self.deletions.create_preview('DELETE', payload)
        sample_ids = list(dict.fromkeys((selected[0], selected[-1])))
        visible = {'chat': marked, 'title': title, 'topic_id': topic_id, 'topic_title': getattr(topic, 'title', None),
                   'scope': scope, 'count': len(selected), 'first_id': selected[0], 'last_id': selected[-1],
                   'excluded_ids_requested': len(excluded),
                   'first_sent_at': str(rows[selected[0]].date), 'last_sent_at': str(rows[selected[-1]].date),
                   'samples': [{'message_id': mid, 'text_excerpt': (rows[mid].message or '')[:160]} for mid in sample_ids]}
        return {'preview_token': preview.token, 'preview_id': preview.preview_id, 'action': 'DELETE',
                'expires_at': preview.expires_at, 'preview': visible}

    def _commit(self, action, body):
        self.read._only(body, {"preview_token", "idempotency_key", "explicit_user_command"})
        if body.get("explicit_user_command") is not True:
            raise BridgeError("An explicit Telegram command is required", status=400, code="explicit_user_commit_required")
        if self.writer is None:
            raise BridgeError("Telegram profile is disconnected", status=503, code="telegram_writer_unconfigured")
        store = self.deletions if action == "DELETE" else self.writes
        result = store.commit(body.get("preview_token"), expected_action=action,
                              idempotency_key=body.get("idempotency_key"),
                              external_write=lambda payload: self._execute(action, payload))
        return {"state": result.state, "idempotent_replay": result.idempotent_replay, "result": result.result}

    def _execute(self, action, payload):
        if action == "DELETE":
            return self._execute_delete(payload)
        from telethon.tl.functions.messages import ForwardMessagesRequest, SendMessageRequest
        from telethon.tl.types import InputReplyToMessage
        from telethon.utils import get_input_peer

        async def operation(client, cross):
            target = _MATCH_TARGET.fullmatch(payload["target"])
            chat_id, topic, drop_author, reply_to = (int(value or 0) for value in target.groups())
            try:
                destination = await _resolve_exact(client, str(chat_id), forum=bool(topic))
                source = await _resolve_exact(client, payload["source"]) if action == "FORWARD" else None
            except BridgeError as exc:
                raise TelegramContractError(exc.code, status=exc.status) from None
            if int(_marked_id(destination)) != chat_id:
                raise TelegramContractError("telegram_target_changed", status=409)
            if topic:
                try:
                    await _exact_topic(client, destination, topic, writing=True)
                except BridgeError as exc:
                    raise TelegramContractError(exc.code, status=exc.status) from None
            if action == "SEND":
                if reply_to:
                    quoted = await client.get_messages(destination, ids=reply_to)
                    if quoted is None or not _belongs_to_topic(quoted, topic):
                        raise TelegramContractError("telegram_topic_reply_mismatch", status=409)
                    dest_peer = get_input_peer(destination)
                    reply = InputReplyToMessage(reply_to_msg_id=reply_to, top_msg_id=topic if topic not in (1, reply_to) else None)
                    request = SendMessageRequest(peer=dest_peer, message=payload["text"], reply_to=reply)
                    cross()
                    sent = client._get_response_message(request, await client(request), dest_peer)
                else:
                    cross()
                    sent = await client.send_message(destination, payload["text"], reply_to=topic if topic != 1 else None, parse_mode=None)
                ids = [_message_id(sent)]
            else:
                source_rows = await client.get_messages(source, ids=payload["message_ids"])
                if any(row is None for row in source_rows) or [_message_id(row) for row in source_rows] != payload["message_ids"]:
                    raise TelegramContractError("forward_source_missing", status=404)
                if getattr(source, "noforwards", False) or any(getattr(row, "noforwards", False) for row in source_rows):
                    raise TelegramContractError("forward_protected_content", status=409)
                dest_peer = get_input_peer(destination)
                request = ForwardMessagesRequest(from_peer=get_input_peer(source), id=payload["message_ids"],
                    to_peer=dest_peer, drop_author=bool(drop_author), top_msg_id=topic if topic > 1 else None)
                cross()
                outcome = await client(request)
                sent = client._get_response_message(request, outcome, dest_peer)
                if not isinstance(sent, list) or len(sent) != len(payload["message_ids"]) or any(row is None for row in sent):
                    raise TelegramContractError("telegram_invalid_receipt", status=502)
                ids = [_message_id(row) for row in sent]
            return {"operation": "REPLY" if reply_to else action, "message_ids": ids, "chat_id": str(chat_id),
                    "topic_id": topic or None, "reply_to_message_id": reply_to or None, "count": len(ids)}

        return asyncio.run(self.writer._with_client_phase(operation))

    def _execute_delete(self, payload):
        if 'message_ids' in payload:
            return self._execute_bulk_delete(payload)
        from telethon.tl.functions.channels import DeleteMessagesRequest as DeleteChannelMessages
        from telethon.tl.functions.messages import DeleteMessagesRequest
        from telethon.tl.types import Channel, Message
        from telethon.utils import get_input_channel

        async def operation(client, cross):
            chat, topic, message_id, scope = (payload[key] for key in ("target", "topic_id", "message_id", "scope"))
            try:
                entity = await _resolve_exact(client, chat, forum=topic is not None)
                if _marked_id(entity) != chat:
                    raise TelegramContractError("delete_target_changed", status=409)
                _, _, fingerprint = await _deletion_target(client, entity, message_id, topic, scope)
            except BridgeError as exc:
                raise TelegramContractError("delete_target_not_found" if exc.status == 404 else exc.code, status=exc.status) from None
            if fingerprint != payload["expected_message_sha256"]:
                raise TelegramContractError("delete_target_changed", status=409)
            request = (DeleteChannelMessages(get_input_channel(entity), [message_id]) if isinstance(entity, Channel)
                       else DeleteMessagesRequest([message_id], revoke=(scope == "for_everyone")))
            cross()
            await client(request)
            if isinstance(await client.get_messages(entity, ids=message_id), Message):
                raise TelegramContractError("telegram_invalid_receipt", status=502)
            return {"operation": "DELETE", "chat_id": chat, "topic_id": topic, "message_ids": [message_id],
                    "scope": scope, "count": 1}

        return asyncio.run(self.writer._with_client_phase(operation))

    def _execute_bulk_delete(self, payload):
        from telethon.tl.functions.channels import DeleteMessagesRequest as DeleteChannelMessages
        from telethon.tl.functions.messages import DeleteMessagesRequest
        from telethon.tl.types import Channel, Message
        from telethon.utils import get_input_channel

        async def operation(client, cross):
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self.writer.config.request_timeout_seconds - 1
            chat, topic, ids, scope = (payload[key] for key in ('target', 'topic_id', 'message_ids', 'scope'))
            result = {'operation': 'DELETE', 'chat_id': chat, 'topic_id': topic, 'scope': scope,
                      'selected_count': len(ids), 'confirmed_count': 0, 'complete': False, 'unknown_count': 0}
            try:
                entity = await _resolve_exact(client, chat, forum=topic is not None)
                if _marked_id(entity) != chat:
                    raise TelegramContractError('delete_target_changed', status=409)
                _check_delete_scope(entity, scope)
                if topic is not None:
                    await _exact_topic(client, entity, topic)
                fingerprint, _ = await _bulk_delete_snapshot(client, entity, topic, ids)
            except BridgeError as exc:
                raise TelegramContractError(exc.code, status=exc.status) from None
            if fingerprint != payload['expected_batch_sha256']:
                raise TelegramContractError('delete_target_changed', status=409)
            channel = get_input_channel(entity) if isinstance(entity, Channel) else None

            async def delete_batch(batch):
                request = (DeleteChannelMessages(channel, batch) if channel is not None else
                           DeleteMessagesRequest(batch, revoke=scope == 'for_everyone'))
                cross()
                await client(request)
                fetched = await client.get_messages(entity, ids=batch)
                if len(fetched) != len(batch) or any(row is not None and row.id != mid for mid, row in zip(batch, fetched)):
                    raise TelegramContractError('telegram_invalid_receipt', status=502)
                return sum(not isinstance(row, Message) for row in fetched)

            for batch in _delete_batches(ids):
                remaining = deadline - loop.time()
                if remaining <= 1:
                    if not result['confirmed_count']:
                        raise TelegramContractError('telegram_timeout', status=504)
                    break
                try:
                    confirmed = await asyncio.wait_for(delete_batch(batch), timeout=remaining)
                except Exception:
                    result['unknown_count'] = len(batch)
                    break
                result['confirmed_count'] += confirmed
                if confirmed < len(batch):
                    break
            result['complete'] = result['confirmed_count'] == len(ids)
            result['count'] = result['confirmed_count']
            result['remaining_count'] = len(ids) - result['confirmed_count'] - result['unknown_count']
            return result

        return asyncio.run(self.writer._with_client_phase(operation))
