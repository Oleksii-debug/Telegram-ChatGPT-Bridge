"""Telegram contacts, membership and administration through profile-bound previews."""
from __future__ import annotations

import asyncio
from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit

from bridge.errors import BridgeError
from bridge.file_access import open_verified_file
from bridge.upload_snapshot import UploadFileIdentity, open_verified_upload_batch
from bridge.validation import bounded_int, bounded_text, entity_ref
from ops.runtime_write_reliability import RollbackSafeReliableWriteStoreProxy
from ops.structured_safe_write import StructuredSafePersistentWriteStore
from ops.telegram_write_adapter import TelegramContractError


MANAGEMENT_ROOT = "/api/v1/management"
MANAGEMENT_READS = {
    f"{MANAGEMENT_ROOT}/contacts": "contacts",
    f"{MANAGEMENT_ROOT}/chat": "chat_info",
    f"{MANAGEMENT_ROOT}/photo": "chat_photo",
    f"{MANAGEMENT_ROOT}/members": "members",
}
MANAGEMENT_PREVIEW = f"{MANAGEMENT_ROOT}/preview"
MANAGEMENT_COMMIT = f"{MANAGEMENT_ROOT}/commit"
MANAGEMENT_EDIT_PHOTO = f"{MANAGEMENT_ROOT}/edit-photo"
_LIMITS = {"chat": 256, "peer": 256, "link": 256, "title": 128, "expected_title": 128, "about": 255,
           "username": 32, "kind": 16, "first_name": 64, "last_name": 64, "phone": 16, "file_ref": 160,
           "scope": 16}
_FIELDS = {
    "join": ({"link"}, set()),
    "leave": ({"chat"}, set()),
    "create_chat": ({"kind", "title"}, {"about"}),
    "rename_chat": ({"chat", "title"}, set()),
    "set_description": ({"chat", "about"}, set()),
    "set_username": ({"chat", "username"}, set()),
    "set_slow_mode": ({"chat", "seconds"}, set()),
    "set_join_approval": ({"chat", "enabled"}, set()),
    "set_history_visibility": ({"chat", "history_visible"}, set()),
    "set_forum": ({"chat", "enabled"}, set()),
    "create_topic": ({"chat", "title"}, set()),
    "rename_topic": ({"chat", "topic_id", "title"}, set()),
    "set_topic_closed": ({"chat", "topic_id", "enabled"}, set()),
    "set_topic_pinned": ({"chat", "topic_id", "enabled"}, set()),
    "set_general_hidden": ({"chat", "enabled"}, set()),
    "delete_topic": ({"chat", "topic_id", "expected_title", "scope"}, set()),
    "set_chat_photo": ({"chat", "file_ref"}, set()),
    "remove_chat_photo": ({"chat"}, set()),
    "set_profile_photo": ({"file_ref"}, set()),
    "remove_profile_photo": (set(), set()),
    "invite_member": ({"chat", "peer"}, set()),
    "remove_member": ({"chat", "peer"}, set()),
    "set_admin_rights": ({"chat", "peer", "rights"}, set()),
    "set_member_banned": ({"chat", "peer", "enabled"}, set()),
    "resolve_join_request": ({"chat", "peer", "enabled"}, set()),
    "create_invite": ({"chat"}, {"expires_in_seconds", "usage_limit", "approval_required"}),
    "revoke_invite": ({"chat", "link"}, set()),
    "delete_chat": ({"chat", "expected_title", "scope"}, set()),
    "clear_dialog_for_me": ({"chat"}, set()),
    "clear_dialog_history": ({"chat", "scope"}, set()),
    "delete_dialog": ({"chat", "scope"}, set()),
    "save_contact": ({"first_name"}, {"peer", "phone", "last_name"}),
    "delete_contact": ({"peer"}, set()),
}
_TOPIC_ACTIONS = {"create_topic", "rename_topic", "set_topic_closed", "set_topic_pinned",
                  "set_general_hidden", "delete_topic"}
_DIALOG_ACTIONS = {"clear_dialog_for_me", "clear_dialog_history", "delete_dialog"}
_ADMIN_PERMISSIONS = {
    "invite_member": "invite_users", "resolve_join_request": "invite_users", "create_invite": "invite_users",
    "revoke_invite": "invite_users", "remove_member": "ban_users", "set_member_banned": "ban_users",
    "set_admin_rights": "add_admins", "rename_topic": "manage_topics", "set_topic_closed": "manage_topics",
    "set_topic_pinned": "manage_topics", "set_general_hidden": "manage_topics", "delete_topic": "delete_messages",
}
_ADMIN = {"rename_chat", "set_description", "set_chat_photo", "remove_chat_photo", "invite_member", "remove_member",
          "set_slow_mode", "set_join_approval", "set_history_visibility", "set_forum"} | _ADMIN_PERMISSIONS.keys()
_ADMIN_RIGHTS = frozenset({
    "change_info", "post_messages", "edit_messages", "delete_messages", "ban_users", "invite_users",
    "pin_messages", "add_admins", "anonymous", "manage_call", "other", "manage_topics",
    "post_stories", "edit_stories", "delete_stories", "manage_direct_messages", "manage_ranks",
})
_OWNER = {"set_username", "delete_chat"}
_USERNAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{3,31}")
_INVITE_HASH = re.compile(r"[A-Za-z0-9_-]{8,128}")
_PHOTO_LIMIT = 5 * 1024 * 1024
_SOURCE_PHOTO_LIMIT = 10 * 1024 * 1024
_SECRET_ARGUMENTS = {"link", "phone"}


def _transform_photo(source, destination, rotation, crop):
    from PIL import Image, ImageOps, UnidentifiedImageError
    try:
        with Image.open(source, formats=("JPEG", "PNG")) as original:
            if original.width * original.height > 24_000_000 or getattr(original, "is_animated", False):
                raise _error("photo_invalid", "Use a still photo no larger than 24 megapixels")
            result = ImageOps.exif_transpose(original)
            if rotation:
                result = result.rotate(-rotation, expand=True)
            if crop:
                left, top, width, height = crop
                if left + width > result.width or top + height > result.height:
                    raise _error("crop_invalid", "The crop is outside the rotated photo")
                result = result.crop((left, top, left + width, top + height))
            if "A" in result.getbands() or "transparency" in result.info:
                rgba = result.convert("RGBA")
                result = Image.new("RGB", rgba.size, "white")
                result.paste(rgba, mask=rgba.getchannel("A"))
            result.convert("RGB").save(destination, "JPEG", quality=90, optimize=True)
            return result.size
    except (OSError, UnidentifiedImageError, Image.DecompressionBombError, ValueError) as exc:
        raise _error("photo_invalid", "The source is not a supported JPEG or PNG photo") from exc


def _error(code, message, status=400):
    return BridgeError(message, status=status, code=f"management_{code}")


def _kind(entity):
    from telethon.tl.types import Channel, Chat, User
    if isinstance(entity, User):
        return "user"
    if isinstance(entity, Chat):
        return "group"
    if isinstance(entity, Channel):
        return "channel" if entity.broadcast else "forum" if entity.forum else "supergroup"
    raise _error("target_not_found", "Telegram peer is unavailable", 404)


def _identity(entity):
    from telethon.utils import get_peer_id
    kind = _kind(entity)
    result = {
        "id": str(get_peer_id(entity)), "kind": kind,
        "name": (" ".join(part for part in (entity.first_name, entity.last_name) if part)
                 if kind == "user" else entity.title),
        "username": getattr(entity, "username", None),
        "creator": bool(getattr(entity, "creator", False)),
        "is_contact": bool(getattr(entity, "contact", False)),
        "left": bool(getattr(entity, "left", False)),
        "photo_id": getattr(getattr(entity, "photo", None), "photo_id", None),
        "active_usernames": sorted(alias.username for alias in (getattr(entity, "usernames", None) or ())
                                   if alias.active),
    }
    if kind == "user":
        result.update(first_name=entity.first_name, last_name=entity.last_name)
    return result


def _snapshot(*values):
    return sha256(json.dumps(values, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def _management_snapshot(operation, details):
    if operation in _TOPIC_ACTIONS - {"create_topic"}:
        topic = details["topic"]
        return _snapshot(details["id"], details["kind"], topic["id"], topic["title"])
    return _snapshot(details)


def _invite(link):
    if link.startswith("@") and _USERNAME.fullmatch(link[1:]):
        return "public", link[1:].lower()
    try:
        url = urlsplit(link)
    except ValueError:
        raise _error("invite_invalid", "Use a Telegram username or t.me invitation") from None
    if (url.scheme != "https" or url.netloc.lower() != "t.me" or url.query or url.fragment or
            not url.path.startswith("/")):
        raise _error("invite_invalid", "Use a Telegram username or t.me invitation")
    path = url.path[1:].removesuffix("/")
    token = path.removeprefix("joinchat/") if path.startswith("joinchat/") else path.removeprefix("+")
    if token != path and _INVITE_HASH.fullmatch(token):
        return "private", token
    if _USERNAME.fullmatch(path):
        return "public", path.lower()
    raise _error("invite_invalid", "Use the group or channel's invitation, not a post link")


class TelegramManagement:
    def __init__(self, application, resolve_exact, find_topic=None):
        self.app, self.read, self.writer = application, application.read_app, application.write_adapter
        self.resolve_exact = resolve_exact
        self.find_topic = find_topic
        self.store = RollbackSafeReliableWriteStoreProxy(StructuredSafePersistentWriteStore(
            self.read.config.private_root / "state" / "management-actions.sqlite3"))
        self.store.recover_on_startup()

    def _protect_argument(self, operation, field, value, *, decrypt=False):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        secret = self.read.config.file_signing_secret
        if not isinstance(secret, str) or len(secret) < 24:
            raise _error("private_preview_unavailable", "Private preview storage is unavailable", 503)
        key = sha256(b"telegram-management-preview-v1\x00" + secret.encode()).digest()
        context = f"{operation}:{field}".encode()
        cipher = AESGCM(key)
        if decrypt:
            raw = urlsafe_b64decode(value)
            return cipher.decrypt(raw[:12], raw[12:], context).decode()
        nonce = secrets.token_bytes(12)
        return urlsafe_b64encode(nonce + cipher.encrypt(nonce, value.encode(), context)).decode()

    async def _resolve(self, client, value):
        from telethon.errors import UsernameInvalidError, UsernameNotOccupiedError
        from telethon.tl.functions.contacts import GetContactsRequest
        if re.fullmatch(r"-?[1-9][0-9]{0,18}", value):
            try:
                return await client.get_entity(int(value))
            except ValueError:
                if not value.startswith("-"):
                    result = await client(GetContactsRequest(hash=0))
                    match = next((user for user in getattr(result, "users", ()) if str(user.id) == value), None)
                    if match is not None:
                        return match
        try:
            return await self.resolve_exact(client, value)
        except BridgeError as exc:
            if exc.status == 409:
                raise
            raise _error("target_not_found", "Telegram peer could not be resolved", 404) from None
        except (ValueError, UsernameInvalidError, UsernameNotOccupiedError):
            raise _error("target_not_found", "Telegram peer could not be resolved uniquely", 404) from None

    def _run_read(self, action):
        backend = self.read.backend
        async def run():
            async with backend._client_session() as client:
                return await action(client)
        return backend._run(run())

    def contacts(self, body):
        from telethon.tl.functions.contacts import GetContactsRequest
        self.read._only(body, {"query", "limit", "offset"})
        query = bounded_text(body.get("query"), field="query", maximum=128).casefold()
        limit = bounded_int(body.get("limit"), field="limit", default=30, minimum=1, maximum=100)
        offset = bounded_int(body.get("offset"), field="offset", default=0, minimum=0, maximum=100000)

        async def load(client):
            response = await client(GetContactsRequest(hash=0))
            rows = [_identity(user) for user in getattr(response, "users", ()) if not getattr(user, "deleted", False)]
            rows = sorted((row for row in rows if query in (row["name"] + " " + (row["username"] or "")).casefold()),
                          key=lambda row: (row["name"].casefold(), row["id"]))
            return {"items": rows[offset:offset + limit], "next_offset": offset + limit if len(rows) > offset + limit else None}
        return self._run_read(load)

    def chat_info(self, body):
        from telethon.tl.functions import channels, messages
        self.read._only(body, {"chat"})
        name = entity_ref(body.get("chat"))
        async def load(client):
            peer = await self._resolve(client, name)
            row = _identity(peer)
            if row["kind"] != "user":
                request = (messages.GetFullChatRequest(peer.id) if row["kind"] == "group"
                           else channels.GetFullChannelRequest(peer))
                full_chat = (await client(request)).full_chat
                row["about"] = full_chat.about
                row["visibility"] = "public" if row["username"] or row["active_usernames"] else "private"
                if getattr(peer, "megagroup", False):
                    row["history_visible"] = not bool(getattr(full_chat, "hidden_prehistory", False))
                    row["forum"] = bool(peer.forum)
            return row
        return self._run_read(load)

    def members(self, body):
        from telethon.tl.functions import channels
        from telethon.tl.types import Channel, ChannelParticipantsSearch

        self.read._only(body, {"chat", "query", "limit", "offset"})
        chat = entity_ref(body.get("chat"))
        query = bounded_text(body.get("query"), field="query", maximum=128)
        limit = bounded_int(body.get("limit"), field="limit", default=30, minimum=1, maximum=100)
        offset = bounded_int(body.get("offset"), field="offset", default=0, minimum=0, maximum=100000)

        async def load(client):
            entity = await self._resolve(client, chat)
            if not isinstance(entity, Channel):
                raise _error("group_required", "Member search requires a Telegram supergroup or channel")
            page = await client(channels.GetParticipantsRequest(entity, ChannelParticipantsSearch(query), offset, limit, 0))
            users = {user.id: user for user in page.users}
            members = []
            roles = {"ChannelParticipantCreator": "owner", "ChannelParticipantAdmin": "admin"}
            for entry in page.participants:
                user = users.get(getattr(entry, "user_id", None))
                if user is not None and not user.deleted:
                    members.append({**_identity(user), "role": roles.get(type(entry).__name__, "member")})
            following = offset + len(page.participants)
            return {"chat_id": _identity(entity)["id"], "items": members,
                    "next_offset": following if page.participants and following < page.count else None}

        return self._run_read(load)

    def chat_photo(self, body):
        self.read._only(body, {"chat"})
        name = entity_ref(body.get("chat"))
        self.read._ensure_storage()
        files = self.read.files

        async def load(client):
            peer = await self._resolve(client, name)
            info = _identity(peer)
            with NamedTemporaryFile(dir=files.root, prefix="telegram-avatar-", suffix=".jpg", delete=False) as temporary:
                path = temporary.name
            path = Path(path)
            retained = False
            try:
                # A file object keeps Telethon from changing the path or inferred extension.
                with path.open("wb") as output:
                    downloaded = await client.download_profile_photo(peer, file=output)
                if downloaded is None or not 0 < path.stat().st_size <= _PHOTO_LIMIT:
                    raise _error("photo_unavailable", "This Telegram profile or chat has no available photo", 404)
                digest = sha256(path.read_bytes()).hexdigest()
                origin = "dl_" + sha256(f'avatar:{info["id"]}:{digest}'.encode()).hexdigest()
                record = files.get_by_origin(origin)
                if record is None:
                    try:
                        record = files.add(path, name="telegram-photo.jpg", mime_type="image/jpeg", origin_key=origin)
                        retained = True
                    except BridgeError as exc:
                        if exc.code != "file_registry_collision" or (record := files.get_by_origin(origin)) is None:
                            raise
                return {"chat": info["id"], **record.public_metadata()}
            finally:
                if not retained:
                    path.unlink(missing_ok=True)
        return self._run_read(load)

    def edit_photo(self, body):
        self.read._only(body, {"file_ref", "rotation", "crop"})
        ref = bounded_text(body.get("file_ref"), field="file_ref", maximum=160, allow_empty=False)
        rotation = bounded_int(body.get("rotation"), field="rotation", default=0, minimum=0, maximum=270)
        if rotation not in (0, 90, 180, 270):
            raise _error("rotation_invalid", "Choose a clockwise rotation of 0, 90, 180 or 270 degrees")
        crop = None
        if "crop" in body:
            fields = ("left", "top", "width", "height")
            box = body["crop"]
            if not isinstance(box, dict) or set(box) != set(fields):
                raise _error("crop_invalid", "Give the exact crop rectangle")
            crop = tuple(bounded_int(box[key], field=key, default=-1, minimum=0 if key in fields[:2] else 1,
                                     maximum=24_000_000) for key in fields)
        if not (rotation or crop):
            raise _error("photo_edit_missing", "Specify a rotation or crop")
        self.read._ensure_storage()
        files = self.read.files
        source_record = files.get(ref)
        if (source_record is None or not 0 < source_record.size <= _SOURCE_PHOTO_LIMIT or
                source_record.mime_type not in {"image/jpeg", "image/png"}):
            raise _error("photo_unavailable", "Stage a JPEG or PNG up to 10 MB on this Telegram profile", 404)
        source = open_verified_file(files, ref)
        if source is None:
            raise _error("photo_unavailable", "The source photo is no longer available", 404)
        path = None
        retained = False
        try:
            with NamedTemporaryFile(dir=files.root, prefix="telegram-edited-", suffix=".jpg", delete=False) as temporary:
                path = Path(temporary.name)
                width, height = _transform_photo(source.handle, temporary, rotation, crop)
            if path.stat().st_size > _PHOTO_LIMIT:
                raise _error("photo_invalid", "The edited photo exceeds 5 MB", 413)
            origin = "dl_" + _snapshot("photo-edit-jpeg-v1", source.record.sha256, rotation, crop)
            record = files.get_by_origin(origin)
            if record is None:
                try:
                    record = files.add(path, name="telegram-photo-edited.jpg", mime_type="image/jpeg", origin_key=origin)
                    retained = True
                except BridgeError as exc:
                    if exc.code != "file_registry_collision" or (record := files.get_by_origin(origin)) is None:
                        raise
            return {**record.public_metadata(), "width": width, "height": height}
        finally:
            source.close()
            if path is not None and not retained:
                path.unlink(missing_ok=True)

    def preview(self, body):
        if self.writer is None:
            raise BridgeError("Telegram profile is disconnected", status=503, code="telegram_writer_unconfigured")
        operation = body.get("operation")
        if not isinstance(operation, str) or operation not in _FIELDS:
            raise _error("operation_invalid", "Choose a supported Telegram management operation")
        required, optional = _FIELDS[operation]
        self.read._only(body, required | optional | {"operation"})
        if not required <= body.keys():
            raise _error("arguments_missing", "Some required details for this operation are missing")
        args = {key: bounded_text(body[key], field=key, maximum=_LIMITS[key],
                                  allow_empty=key in {"about", "username", "last_name"})
                for key in (required | optional) & _LIMITS.keys() if key in body}
        if operation == "set_slow_mode":
            if type(body["seconds"]) is not int or body["seconds"] not in (0, 10, 30, 60, 300, 900, 3600):
                raise _error("slow_mode_invalid", "Use Telegram's supported slow-mode interval")
            args["seconds"] = str(body["seconds"])
        for flag in (required | optional) & {"enabled", "history_visible", "approval_required"}:
            if flag not in body:
                continue
            if type(body[flag]) is not bool:
                code = "join_approval_invalid" if operation == "set_join_approval" else "invalid_boolean"
                raise _error(code, "Choose true or false for the requested setting")
            args[flag] = str(body[flag]).lower()
        if "topic_id" in required:
            topic_id = body["topic_id"]
            if type(topic_id) is not int or not 1 <= topic_id <= 2**31 - 1:
                raise _error("invalid_topic_id", "Use an exact Telegram topic ID")
            args["topic_id"] = str(topic_id)
        if operation == "set_admin_rights":
            rights = body["rights"]
            if (not isinstance(rights, list) or len(rights) > len(_ADMIN_RIGHTS)
                    or any(not isinstance(right, str) or right not in _ADMIN_RIGHTS for right in rights)):
                raise _error("invalid_admin_rights", "Choose exact Telegram admin permissions")
            args["rights"] = ",".join(sorted(set(rights)))
        for field, minimum, maximum in (("expires_in_seconds", 60, 31536000), ("usage_limit", 1, 100000)):
            if field in body:
                args[field] = str(bounded_int(body[field], field=field, default=0, minimum=minimum, maximum=maximum))
        if operation == "create_invite" and args.get("approval_required") == "true" and "usage_limit" in args:
            raise _error("invalid_invite_options", "An invite needing approval cannot also have a usage limit")
        if operation in {"clear_dialog_history", "delete_dialog"} and args["scope"] not in {"for_me", "for_everyone"}:
            raise _error("delete_scope_invalid", "Choose whether to delete only for yourself or for both sides")
        if operation in {"delete_chat", "delete_topic"} and args["scope"] != "for_everyone":
            raise _error("delete_scope_invalid", "Explicitly choose deletion for everyone")
        if operation == "save_contact" and (("peer" in args) == ("phone" in args)):
            raise _error("user_required", "Specify one Telegram person or one phone number")
        if "phone" in args and not re.fullmatch(r"\+[1-9][0-9]{7,14}", args["phone"]):
            raise _error("phone_invalid", "Use an international phone number beginning with +")
        if operation == "create_chat" and args["kind"] not in ("group", "forum", "channel"):
            raise _error("chat_kind_invalid", "Choose group, forum or channel")
        if operation == "set_username":
            args["username"] = args["username"].removeprefix("@").lower()
            if args["username"] and not _USERNAME.fullmatch(args["username"]):
                raise _error("username_invalid", "Use a valid Telegram public username or an empty value for private")

        async def prepare(client):
            _, _, details = await self._preflight(client, operation, args)
            return details
        details = self._run_read(prepare)
        saved = {key: self._protect_argument(operation, key, value) if key in _SECRET_ARGUMENTS else value
                 for key, value in args.items()}
        change = self.store.create_preview("MANAGE", {
            "operation": operation, "arguments": saved, "expected_sha256": _management_snapshot(operation, details),
        })
        visible = {key: value for key, value in args.items() if key not in {"phone", "link", "file_ref"}}
        if "phone" in args:
            visible["phone_ending"] = args["phone"][-4:]
        return {"preview_token": change.token, "preview_id": change.preview_id, "action": "MANAGE",
                "expires_at": change.expires_at, "preview": {"operation": operation, "target": details, **visible}}

    async def _preflight(self, client, operation, args):
        from telethon.tl.functions import channels, messages
        from telethon.tl.types import Channel, Chat, User
        target = peer = None
        info = {}
        if operation == "join":
            mode, lookup = _invite(args["link"])
            if mode == "public":
                entity = await self._resolve(client, "@" + lookup)
                if not isinstance(entity, Channel):
                    raise _error("group_required", "This public Telegram address is not a group or channel")
                return entity, lookup, {"invite": mode, **_identity(entity)}
            result = await client(messages.CheckChatInviteRequest(lookup))
            existing = getattr(result, "chat", None)
            if existing is not None:
                return existing, lookup, {"invite": mode, **_identity(existing),
                                           "joined": type(result).__name__ == "ChatInviteAlready"}
            return None, lookup, {"invite": mode, "name": result.title,
                                  "request_needed": bool(getattr(result, "request_needed", False)),
                                  "kind": "channel" if result.channel and not result.megagroup else "group"}
        if "chat" in args:
            target = await self._resolve(client, args["chat"])
            info = _identity(target)
            if operation in _DIALOG_ACTIONS and not isinstance(target, User):
                raise _error("user_required", "Only personal dialogs can be cleared by this operation")
            if operation in _DIALOG_ACTIONS:
                last = await client.get_messages(target, limit=1)
                info["through_message_id"] = last[0].id if last else 0
            if operation not in _DIALOG_ACTIONS and not isinstance(target, (Channel, Chat)):
                raise _error("group_required", "Select a Telegram group or channel")
            if operation in _OWNER and not info["creator"]:
                raise _error("requires_owner", "Telegram requires the group or channel owner", 409)
            if operation in _ADMIN and not info["creator"]:
                needed = _ADMIN_PERMISSIONS.get(operation, "change_info")
                if not getattr(getattr(target, "admin_rights", None), needed, False):
                    raise _error("requires_admin", "This Telegram profile lacks the required admin permission", 409)
            if operation == "leave" and info["creator"]:
                raise _error("requires_owner", "Transfer group or channel ownership before leaving", 409)
            if operation == "delete_chat" and info["name"] != args["expected_title"]:
                raise _error("target_changed", "The exact title does not match the selected group or channel", 409)
            if operation == "set_description":
                request = (messages.GetFullChatRequest(target.id) if isinstance(target, Chat)
                           else channels.GetFullChannelRequest(target))
                info["about"] = (await client(request)).full_chat.about
            if operation in {"set_history_visibility", "set_forum"} | _TOPIC_ACTIONS:
                if not isinstance(target, Channel) or not target.megagroup:
                    raise _error("group_required", "This setting requires a Telegram supergroup")
            if operation == "set_history_visibility":
                full = (await client(channels.GetFullChannelRequest(target))).full_chat
                info["history_visible"] = not bool(getattr(full, "hidden_prehistory", False))
            if operation == "set_forum":
                info["forum"] = bool(target.forum)
            if operation in _TOPIC_ACTIONS:
                if not target.forum:
                    raise _error("telegram_chat_has_no_topics", "Enable forum topics in the group first")
                if operation != "create_topic":
                    topic_id = 1 if operation == "set_general_hidden" else int(args["topic_id"])
                    if operation == "delete_topic" and topic_id == 1:
                        raise _error("general_topic_delete_forbidden", "Telegram's General topic cannot be deleted", 409)
                    topic = await self.find_topic(client, target, topic_id)
                    if operation == "delete_topic" and topic.title != args["expected_title"]:
                        raise _error("target_changed", "The exact title does not match the selected topic", 409)
                    info["topic"] = {"id": topic_id, "title": topic.title, "closed": bool(topic.closed),
                                     "pinned": bool(getattr(topic, "pinned", False)),
                                     "hidden": bool(getattr(topic, "hidden", False))}
            if operation in {"set_admin_rights", "set_member_banned"} and not isinstance(target, Channel):
                raise _error("group_required", "This setting requires a Telegram supergroup or channel")
            if operation == "revoke_invite":
                mode, lookup = _invite(args["link"])
                if mode != "private":
                    raise _error("invite_invalid", "Select an exact private invitation")
                result = await client(messages.GetExportedChatInviteRequest(target, "https://t.me/+" + lookup))
                if not hasattr(result, "invite"):
                    raise _error("invite_invalid", "Invitation does not belong to the selected chat")
                info["invite_revoked"] = bool(result.invite.revoked)
            if operation in {"set_slow_mode", "set_join_approval"}:
                if not isinstance(target, Channel) or not target.megagroup:
                    raise _error("group_required", "This setting requires a Telegram supergroup")
                if operation == "set_slow_mode":
                    full = (await client(channels.GetFullChannelRequest(target))).full_chat
                    info["slow_mode_seconds"] = getattr(full, "slowmode_seconds", None) or 0
                else:
                    if not (info["username"] or info["active_usernames"]):
                        raise _error("group_required", "Group-wide join approval requires a public supergroup")
                    info["join_approval"] = bool(target.join_request)
            if operation == "set_username":
                if not isinstance(target, Channel):
                    raise _error("group_required", "A public username requires a supergroup or channel")
                current = (target.username or "").casefold()
                if not args["username"] and any(alias.casefold() != current for alias in info["active_usernames"]):
                    raise _error("conflicting_usernames", "Other active Telegram usernames must be removed first", 409)
                if args["username"] and args["username"] != current and not await client(
                        channels.CheckUsernameRequest(target, args["username"])):
                    raise _error("username_unavailable", "This public Telegram username is unavailable", 409)
        if "peer" in args:
            peer = await self._resolve(client, args["peer"])
            if not isinstance(peer, User):
                raise _error("user_required", "Select a Telegram person")
            if peer.is_self:
                raise _error("cannot_manage_self", "Use your profile settings or the leave operation for your own profile")
            if operation == "delete_contact" and not peer.contact:
                raise _error("contact_required", "This Telegram user is not saved as a contact", 409)
            info["person"] = _identity(peer)
        if operation.endswith("profile_photo"):
            target = await client.get_me()
            info = _identity(target)
        if "file_ref" in args:
            self.read._ensure_storage()
            photo = self.read.files.get(args["file_ref"])
            if (photo is None or not 0 < photo.size <= _PHOTO_LIMIT or
                    photo.mime_type not in {"image/jpeg", "image/png"}):
                raise _error("photo_unavailable", "Stage a JPEG or PNG up to 5 MB on the selected profile", 404)
            info["photo"] = photo.public_metadata()
        return target, peer, info

    def commit(self, body):
        self.read._only(body, {"preview_token", "idempotency_key", "explicit_user_command"})
        if body.get("explicit_user_command") is not True:
            raise BridgeError("An explicit Telegram command is required", code="explicit_user_commit_required")
        if self.writer is None:
            raise BridgeError("Telegram profile is disconnected", status=503, code="telegram_writer_unconfigured")
        result = self.store.commit(body.get("preview_token"), expected_action="MANAGE",
                                   idempotency_key=body.get("idempotency_key"), external_write=self._execute)
        return {"state": result.state, "result": result.result, "idempotent_replay": result.idempotent_replay}

    def _execute(self, payload):
        from cryptography.exceptions import InvalidTag
        async def perform(client, cross):
            operation = payload["operation"]
            try:
                args = {key: self._protect_argument(operation, key, value, decrypt=True)
                        if key in _SECRET_ARGUMENTS else value for key, value in payload["arguments"].items()}
                target, peer, details = await self._preflight(client, operation, args)
            except BridgeError as exc:
                raise TelegramContractError(exc.code, status=exc.status) from None
            except (InvalidTag, UnicodeError, ValueError):
                raise TelegramContractError("management_target_changed", status=409) from None
            if _management_snapshot(operation, details) != payload["expected_sha256"]:
                raise TelegramContractError("management_target_changed", status=409)
            return await self._apply(client, cross, operation, args, target, peer, details)
        return asyncio.run(self.writer._with_client_phase(perform))

    async def _upload_photo(self, client, record):
        identity = UploadFileIdentity(record["file_ref"], record["sha256"], record["size"])
        batch = open_verified_upload_batch(self.read.files, [identity], max_files=1,
                                           max_file_bytes=_PHOTO_LIMIT, max_total_bytes=_PHOTO_LIMIT)
        if batch is None:
            raise TelegramContractError("management_photo_unavailable", status=404)
        try:
            return await client.upload_file(batch.files[0])
        finally:
            batch.close()

    async def _apply(self, client, cross, operation, args, target, peer, details):
        from telethon.errors import InviteHashExpiredError, InviteHashInvalidError, InviteRequestSentError
        from telethon.tl.functions import channels, contacts, messages, photos
        from telethon.tl.types import (
            Channel, ChannelParticipantBanned, ChannelParticipantLeft, Chat, ChatAdminRights, ChatBannedRights, InputChatPhotoEmpty,
            InputChatUploadedPhoto, InputPhoneContact, InputUserSelf, MessageActionChatJoinedByLink,
            MessageActionChatJoinedByRequest, PeerChannel, PeerChat,
        )
        from telethon.utils import get_input_photo, get_peer_id

        basic = isinstance(target, Chat)
        receipt = {"operation": operation, "outcome": "applied"}
        if "id" in details:
            receipt["chat_id"] = details["id"]
        if "person" in details:
            receipt["contact_id"] = details["person"]["id"]
        current = {
            "rename_chat": ("name", "title"), "set_description": ("about", "about"),
            "set_username": ("username", "username"), "set_slow_mode": ("slow_mode_seconds", "seconds"),
            "set_join_approval": ("join_approval", "enabled"),
            "set_history_visibility": ("history_visible", "history_visible"), "set_forum": ("forum", "enabled"),
        }.get(operation)
        if current:
            info_field, argument_field = current
            observed = details.get(info_field)
            comparable = "" if observed is None else str(observed)
            if argument_field in {"username", "enabled", "history_visible"}:
                comparable = comparable.lower()
            if comparable == args[argument_field]:
                return {**receipt, "outcome": "already_applied", info_field: observed}
        if operation == "remove_chat_photo" and details["photo_id"] is None:
            return {**receipt, "outcome": "already_absent"}
        if operation in _TOPIC_ACTIONS:
            return await self._apply_topic(client, cross, operation, args, target, details, receipt)
        if operation == "join":
            receipt["name"] = details["name"]
            if details["invite"] == "public":
                if not details["left"]:
                    return {**receipt, "outcome": "already_member"}
                request = channels.JoinChannelRequest(target)
            else:
                if details.get("joined"):
                    return {**receipt, "outcome": "already_member"}
                request = messages.ImportChatInviteRequest(peer)
            cross()
            try:
                result = await client(request)
            except InviteRequestSentError:
                return {**receipt, "outcome": "approval_requested"}
            matches = [obj for obj in getattr(result, "chats", ()) if isinstance(obj, (Channel, Chat))
                       and obj.title == details["name"] and not getattr(obj, "left", False)]
            if len(matches) == 1:
                receipt["chat_id"] = _identity(matches[0])["id"]
            if "chat_id" not in receipt and details["invite"] == "private":
                event_ids = {
                    str(get_peer_id(message.peer_id)) for update in getattr(result, "updates", ())
                    if (message := getattr(update, "message", None)) is not None
                    and isinstance(getattr(message, "action", None), (MessageActionChatJoinedByLink, MessageActionChatJoinedByRequest))
                    and isinstance(getattr(message, "peer_id", None), (PeerChat, PeerChannel))
                }
                if len(event_ids) == 1:
                    receipt["chat_id"] = event_ids.pop()
            if "chat_id" not in receipt and details["invite"] == "private":
                try:
                    joined = await client(messages.CheckChatInviteRequest(peer))
                except (InviteHashExpiredError, InviteHashInvalidError):
                    pass  # An invitation with a usage limit can already be consumed.
                else:
                    if type(joined).__name__ == "ChatInviteAlready":
                        receipt["chat_id"] = _identity(joined.chat)["id"]
            return receipt
        if operation == "create_chat":
            kind = args["kind"]
            cross()
            result = await client(channels.CreateChannelRequest(title=args["title"], about=args.get("about", ""),
                                  broadcast=(kind == "channel"), megagroup=(kind != "channel"), forum=(kind == "forum")))
            created = [obj for obj in getattr(result, "chats", ()) if isinstance(obj, Channel) and obj.creator
                       and obj.title == args["title"]]
            if len(created) != 1:
                raise TelegramContractError("telegram_invalid_receipt", status=502)
            return {**receipt, **_identity(created[0]), "visibility": "private"}
        if operation == "save_contact":
            if peer is None:
                request = contacts.ImportContactsRequest([InputPhoneContact(
                    client_id=0, phone=args["phone"], first_name=args["first_name"], last_name=args.get("last_name", ""))])
            else:
                last_name = args.get("last_name", peer.last_name or "")
                request = contacts.AddContactRequest(peer, args["first_name"], last_name, "")
            cross()
            result = await client(request)
            if peer is None:
                imported = getattr(result, "imported", ())
                if not imported:
                    return {**receipt, "outcome": "phone_submitted_without_telegram_match"}
                receipt["contact_id"] = str(imported[0].user_id)
            return receipt
        if operation == "set_profile_photo":
            request = photos.UploadProfilePhotoRequest(file=await self._upload_photo(client, details["photo"]))
        elif operation == "remove_profile_photo":
            full = await client(photos.GetUserPhotosRequest(InputUserSelf(), 0, 0, 1))
            if not full.photos:
                return {**receipt, "outcome": "already_absent"}
            photo = full.photos[0]
            if photo.id != details["photo_id"]:
                raise TelegramContractError("management_target_changed", status=409)
            request = photos.DeletePhotosRequest([get_input_photo(photo)])
        elif operation in {"set_chat_photo", "remove_chat_photo"}:
            photo = (InputChatUploadedPhoto(file=await self._upload_photo(client, details["photo"]))
                     if operation == "set_chat_photo" else InputChatPhotoEmpty())
            request = messages.EditChatPhotoRequest(target.id, photo) if basic else channels.EditPhotoRequest(target, photo)
        elif operation == "rename_chat":
            request = (messages.EditChatTitleRequest(target.id, args["title"]) if basic
                       else channels.EditTitleRequest(target, args["title"]))
        elif operation == "invite_member":
            request = (messages.AddChatUserRequest(target.id, peer, 0) if basic
                       else channels.InviteToChannelRequest(target, [peer]))
        elif operation == "set_admin_rights":
            selected = set(filter(None, args["rights"].split(",")))
            request = channels.EditAdminRequest(target, peer, ChatAdminRights(**dict.fromkeys(selected, True)), rank="")
        elif operation == "set_member_banned":
            request = channels.EditBannedRequest(
                target, peer, ChatBannedRights(until_date=None, view_messages=args["enabled"] == "true"))
        elif operation == "resolve_join_request":
            request = messages.HideChatJoinRequestRequest(target, peer, approved=args["enabled"] == "true")
        elif operation == "create_invite":
            expiry = (datetime.now(timezone.utc) + timedelta(seconds=int(args["expires_in_seconds"]))) if "expires_in_seconds" in args else None
            request = messages.ExportChatInviteRequest(
                target, request_needed=args.get("approval_required") == "true", expire_date=expiry,
                usage_limit=int(args["usage_limit"]) if "usage_limit" in args else None)
            cross()
            invitation = await client(request)
            if not getattr(invitation, "link", None):
                raise TelegramContractError("telegram_invalid_receipt", status=502)
            return {**receipt, "invite_link": invitation.link}
        elif operation == "revoke_invite":
            if details["invite_revoked"]:
                return {**receipt, "outcome": "already_applied"}
            _, invite_hash = _invite(args["link"])
            request = messages.EditExportedChatInviteRequest(target, "https://t.me/+" + invite_hash, revoked=True)
        elif operation == "remove_member":
            if basic:
                request = messages.DeleteChatUserRequest(target.id, peer, revoke_history=False)
            else:
                from telethon.errors import UserNotParticipantError
                try:
                    member = await client(channels.GetParticipantRequest(target, peer))
                except UserNotParticipantError:
                    return {**receipt, "outcome": "already_absent"}
                participant = member.participant
                if isinstance(participant, ChannelParticipantLeft) or (isinstance(participant, ChannelParticipantBanned)
                        and (participant.left or participant.banned_rights.view_messages)):
                    return {**receipt, "outcome": "already_absent"}
                deadline = datetime.now(timezone.utc) + timedelta(seconds=65)
                request = channels.EditBannedRequest(target, peer, ChatBannedRights(until_date=deadline, view_messages=True))
                receipt["can_rejoin_after"] = deadline.isoformat()
        elif operation in _DIALOG_ACTIONS:
            if not details["through_message_id"]:
                return {**receipt, "outcome": "already_empty"}
            scope = args.get("scope", "for_me")
            receipt["scope"] = scope
            request = messages.DeleteHistoryRequest(target, details["through_message_id"],
                just_clear=operation == "clear_dialog_history", revoke=scope == "for_everyone")
            cross()
            for _ in range(16):
                if not (await client(request)).offset:
                    return receipt
            return {**receipt, "outcome": "partially_cleared"}
        else:
            request = {
                "leave": lambda: (messages.DeleteChatUserRequest(target.id, InputUserSelf(), revoke_history=False)
                                  if basic else channels.LeaveChannelRequest(target)),
                "set_description": lambda: messages.EditChatAboutRequest(target, args["about"]),
                "set_username": lambda: channels.UpdateUsernameRequest(target, args["username"]),
                "set_slow_mode": lambda: channels.ToggleSlowModeRequest(target, int(args["seconds"])),
                "set_join_approval": lambda: channels.ToggleJoinRequestRequest(target, args["enabled"] == "true"),
                "set_history_visibility": lambda: channels.TogglePreHistoryHiddenRequest(
                    target, enabled=args["history_visible"] == "false"),
                "set_forum": lambda: channels.ToggleForumRequest(target, enabled=args["enabled"] == "true", tabs=False),
                "delete_chat": lambda: (messages.DeleteChatRequest(target.id) if basic else channels.DeleteChannelRequest(target)),
                "delete_contact": lambda: contacts.DeleteContactsRequest([peer]),
            }[operation]()
        cross()
        result = await client(request)
        if result is False:
            raise TelegramContractError("telegram_invalid_receipt", status=502)
        if getattr(result, "missing_invitees", ()):
            return {**receipt, "outcome": "invitation_not_delivered"}
        if operation == "set_username":
            receipt.update(username=args["username"] or None, visibility="public" if args["username"] else "private")
        if operation == "set_history_visibility":
            full = (await client(channels.GetFullChannelRequest(target))).full_chat
            visible = not bool(getattr(full, "hidden_prehistory", False))
            if visible != (args["history_visible"] == "true"):
                raise TelegramContractError("telegram_invalid_receipt", status=502)
            receipt["history_visible"] = visible
        return receipt

    async def _apply_topic(self, client, cross, operation, args, target, details, receipt):
        from telethon.errors import RPCError
        from telethon.tl.functions import messages
        from telethon.tl.types import MessageActionTopicCreate
        from telethon.utils import get_peer_id

        if operation == "create_topic":
            request = messages.CreateForumTopicRequest(peer=target, title=args["title"])
            cross()
            updates = await client(request)
            ids = {
                row.id for update in getattr(updates, "updates", ())
                if (row := getattr(update, "message", None)) is not None
                and isinstance(getattr(row, "action", None), MessageActionTopicCreate)
                and row.action.title == args["title"] and row.peer_id is not None
                and str(get_peer_id(row.peer_id)) == receipt["chat_id"]
            }
            if len(ids) != 1:
                raise TelegramContractError("telegram_invalid_receipt", status=502)
            topic_id = ids.pop()
            topic = await self.find_topic(client, target, topic_id)
            return {**receipt, "topic_id": topic_id, "title": topic.title}

        topic_id = details["topic"]["id"]
        receipt["topic_id"] = topic_id
        if operation == "delete_topic":
            request = messages.DeleteTopicHistoryRequest(peer=target, top_msg_id=topic_id)
            cross()
            for _ in range(16):
                if not (await client(request)).offset:
                    try:
                        await self.find_topic(client, target, topic_id)
                    except BridgeError as error:
                        if error.code == "telegram_topic_not_found":
                            return receipt
                        raise
                    raise TelegramContractError("telegram_invalid_receipt", status=502)
            return {**receipt, "outcome": "partially_deleted"}

        setting, value = (("title", args["title"]) if operation == "rename_topic" else
                          ({"set_topic_closed": "closed", "set_topic_pinned": "pinned", "set_general_hidden": "hidden"}[operation],
                           args["enabled"] == "true"))
        if details["topic"][setting] == value:
            return {**receipt, "outcome": "already_applied", setting: value}
        request = (messages.UpdatePinnedForumTopicRequest(peer=target, topic_id=topic_id, pinned=value) if setting == "pinned"
                   else messages.EditForumTopicRequest(peer=target, topic_id=topic_id, **{setting: value}))
        cross()
        try:
            await client(request)
        except RPCError as error:
            if type(error).__name__ != "TopicNotModifiedError":
                self.read.audit.write("telegram_topic_edit_rpc_error", route=operation, error_code=type(error).__name__)
                raise
        for delay in (0, 0.25, 0.75):
            if delay:
                await asyncio.sleep(delay)
            topic = await self.find_topic(client, target, topic_id)
            observed = topic.title if setting == "title" else bool(getattr(topic, setting, False))
            if observed == value:
                return {**receipt, setting: value}
        self.read.audit.write("telegram_topic_readback_error", route=operation, error_code="telegram_invalid_receipt")
        raise TelegramContractError("telegram_invalid_receipt", status=502)
