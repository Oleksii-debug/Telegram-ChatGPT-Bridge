import asyncio
from datetime import datetime, timezone
from io import BytesIO
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock

from telethon.errors import InviteRequestSentError
from telethon.tl.functions import channels, contacts, messages
from telethon.tl.types import Channel, ChatPhotoEmpty, User

from bridge.errors import BridgeError
from bridge.telegram_management import TelegramManagement, _invite, _management_snapshot, _snapshot, _transform_photo
from ops.telegram_write_adapter import TelegramContractError
from ops.write_safety import normalize_write_payload


def group(*, creator=True):
    return Channel(id=31, title="Isolated group", photo=ChatPhotoEmpty(), date=datetime.now(timezone.utc),
                   access_hash=4, megagroup=True, creator=creator)


class ManagementTests(unittest.IsolatedAsyncioTestCase):
    def test_topic_snapshot_pins_identity_across_close_state_changes(self):
        state = {"id": "-1000000000031", "kind": "forum", "topic": {"id": 317, "title": "QA", "closed": True}}
        before = _management_snapshot("set_topic_closed", state)
        state["topic"]["closed"] = False
        self.assertEqual(_management_snapshot("set_topic_closed", state), before)
        state["topic"]["title"] = "Different title"
        self.assertNotEqual(_management_snapshot("set_topic_closed", state), before)

    async def test_history_visibility_inverts_telegram_flag_and_verifies_state(self):
        application = self.manager()
        client = AsyncMock(side_effect=[True, SimpleNamespace(full_chat=SimpleNamespace(hidden_prehistory=False))])
        result = await application._apply(client, lambda: None, "set_history_visibility",
                                          {"history_visible": "true"}, group(), None,
                                          {"id": "-1000000000031", "history_visible": False})
        request = client.await_args_list[0].args[0]
        self.assertIsInstance(request, channels.TogglePreHistoryHiddenRequest)
        self.assertFalse(request.enabled)
        self.assertTrue(result["history_visible"])

    async def test_topic_delete_uses_exact_topic_id_and_checks_absence(self):
        application = self.manager()
        application.find_topic = AsyncMock(side_effect=BridgeError(
            "Not found", status=404, code="telegram_topic_not_found"))
        client = AsyncMock(return_value=SimpleNamespace(offset=0))
        target = group()
        result = await application._apply(client, lambda: None, "delete_topic", {},
                                          target, None, {"topic": {"id": 317}})
        request = client.await_args.args[0]
        self.assertIsInstance(request, messages.DeleteTopicHistoryRequest)
        self.assertEqual(request.top_msg_id, 317)
        application.find_topic.assert_awaited_once_with(client, target, 317)
        self.assertEqual(result["topic_id"], 317)

    def test_private_invite_and_phone_are_encrypted_and_field_bound(self):
        from cryptography.exceptions import InvalidTag
        application = self.manager()
        application.read = SimpleNamespace(config=SimpleNamespace(file_signing_secret="synthetic-key-material-for-a-test"))
        token = application._protect_argument("join", "link", "https://t.me/+SyntheticInvite")
        self.assertNotIn("SyntheticInvite", token)
        self.assertEqual(application._protect_argument("join", "link", token, decrypt=True),
                         "https://t.me/+SyntheticInvite")
        with self.assertRaises(InvalidTag):
            application._protect_argument("save_contact", "phone", token, decrypt=True)

    def test_photo_rotates_before_cropping_and_creates_a_separate_jpeg(self):
        from PIL import Image
        source, result = BytesIO(), BytesIO()
        Image.new("RGB", (320, 240), "blue").save(source, "PNG")
        original = source.getvalue()
        self.assertEqual(_transform_photo(source, result, 90, (0, 200, 100, 50)), (100, 50))
        self.assertEqual(source.getvalue(), original)
        with Image.open(result) as rendered:
            self.assertEqual((rendered.format, rendered.size), ("JPEG", (100, 50)))
        with self.assertRaises(BridgeError) as crop:
            _transform_photo(source, BytesIO(), 90, (230, 0, 20, 20))
        self.assertEqual(crop.exception.code, "management_crop_invalid")

    def manager(self):
        application = object.__new__(TelegramManagement)
        application._resolve = AsyncMock()
        return application

    def test_invite_parser_rejects_non_telegram_links_and_posts(self):
        self.assertEqual(_invite("@SyneriaQA"), ("public", "syneriaqa"))
        self.assertEqual(_invite("https://t.me/+Invite_Code-62"), ("private", "Invite_Code-62"))
        for url in ("https://example.org/t.me/+Invite_Code-62", "https://t.me/name/23",
                    "https://t.me@site.example/name", "https://t.me:443/name", "https://t.me/name?join=1"):
            with self.subTest(url=url), self.assertRaises(BridgeError):
                _invite(url)

    async def test_private_join_reports_requests_without_claiming_membership(self):
        application = self.manager()
        client = AsyncMock(side_effect=InviteRequestSentError(None))
        effects = []
        receipt = await application._apply(client, lambda: effects.append(True), "join", {}, None,
                                           "token-abcdef", {"invite": "private", "name": "Isolated group"})
        self.assertEqual(receipt, {"operation": "join", "outcome": "approval_requested", "name": "Isolated group"})
        self.assertIsInstance(client.await_args.args[0], messages.ImportChatInviteRequest)
        self.assertEqual(effects, [True])

    async def test_join_receipt_pins_target_when_telegram_returns_linked_chats(self):
        application = self.manager()
        target, unrelated = group(), group()
        unrelated.title, unrelated.id = "Unrelated chat", 32
        client = AsyncMock(return_value=SimpleNamespace(chats=[unrelated, target]))
        receipt = await application._apply(client, lambda: None, "join", {}, None, "token-abcdef",
                                           {"invite": "private", "name": target.title})
        self.assertEqual(receipt["chat_id"], "-1000000000031")

    async def test_create_channel_uses_broadcast_and_returns_a_private_owned_channel(self):
        room = group()
        room.broadcast, room.megagroup = True, False
        application = self.manager()
        client = AsyncMock(return_value=SimpleNamespace(chats=[room]))
        receipt = await application._apply(client, lambda: None, "create_chat",
                                           {"kind": "channel", "title": room.title}, None, None, {})
        request = client.await_args.args[0]
        self.assertIsInstance(request, channels.CreateChannelRequest)
        self.assertTrue(request.broadcast)
        self.assertFalse(request.megagroup)
        self.assertEqual((receipt["kind"], receipt["visibility"]), ("channel", "private"))

    def test_whole_group_deletion_requires_explicit_scope_before_telegram_call(self):
        application = self.manager()
        application.writer = object()
        application.read = SimpleNamespace(_only=lambda *args: None)
        with self.assertRaises(BridgeError) as missing:
            application.preview({"operation": "delete_chat", "chat": "Isolated group", "expected_title": "Isolated group"})
        self.assertEqual(missing.exception.code, "management_arguments_missing")
        with self.assertRaises(BridgeError) as scope:
            application.preview({"operation": "delete_chat", "chat": "Isolated group", "expected_title": "Isolated group",
                                 "scope": "for_me"})
        self.assertEqual(scope.exception.code, "management_delete_scope_invalid")

    async def test_group_deletion_requires_owner_and_exact_title(self):
        application = self.manager()
        client = AsyncMock()
        application._resolve.return_value = group(creator=False)
        with self.assertRaises(BridgeError) as missing_owner:
            await application._preflight(client, "delete_chat", {"chat": "-1000000000031", "expected_title": "Isolated group"})
        self.assertEqual(missing_owner.exception.code, "management_requires_owner")
        application._resolve.return_value = group()
        with self.assertRaises(BridgeError) as wrong_title:
            await application._preflight(client, "delete_chat", {"chat": "-1000000000031", "expected_title": "Different title"})
        self.assertEqual(wrong_title.exception.code, "management_target_changed")
        client.assert_not_awaited()

    async def test_changed_target_cannot_cross_effect_boundary(self):
        application = self.manager()
        application._resolve.return_value = group()
        client = AsyncMock()
        effects = []
        class Writer:
            async def _with_client_phase(self, operation):
                return await operation(client, lambda: effects.append(True))
        application.writer = Writer()
        changed = normalize_write_payload("MANAGE", {
            "operation": "rename_chat", "arguments": {"chat": "Isolated group", "title": "New title"},
            "expected_sha256": _snapshot({"id": "123", "name": "Isolated group"}),
        })
        with self.assertRaises(TelegramContractError) as mismatch:
            await asyncio.to_thread(application._execute, changed)
        self.assertEqual(mismatch.exception.code, "management_target_changed")
        client.assert_not_awaited()
        self.assertEqual(effects, [])

    async def test_contact_edit_does_not_share_callers_phone_number(self):
        application = self.manager()
        client = AsyncMock(return_value=SimpleNamespace())
        peer = User(id=8, access_hash=7, contact=True, last_name="Existing surname")
        receipt = await application._apply(client, lambda: None, "save_contact", {"first_name": "Sample"},
                                           None, peer, {"person": {"id": "8"}})
        query = client.await_args.args[0]
        self.assertIsInstance(query, contacts.AddContactRequest)
        self.assertEqual(query.first_name, "Sample")
        self.assertEqual(query.last_name, "Existing surname")
        self.assertEqual(query.phone, "")
        self.assertFalse(query.add_phone_privacy_exception)
        self.assertEqual(receipt["contact_id"], "8")

    async def test_public_name_removal_targets_exact_group_and_returns_private(self):
        client = AsyncMock(return_value=True)
        application = self.manager()
        receipt = await application._apply(client, lambda: None, "set_username", {"username": ""},
                                           group(), None, {"id": "-1000000000031", "username": "sampleqa"})
        query = client.await_args.args[0]
        self.assertIsInstance(query, channels.UpdateUsernameRequest)
        self.assertEqual(query.username, "")
        self.assertEqual(receipt["visibility"], "private")

    async def test_clear_dialog_keeps_other_side_and_only_approved_range(self):
        application = self.manager()
        client = AsyncMock(side_effect=[SimpleNamespace(offset=1), SimpleNamespace(offset=0)])
        effects = []
        receipt = await application._apply(client, lambda: effects.append(True), "clear_dialog_for_me", {},
                                           User(id=8, access_hash=7), None, {"id": "8", "through_message_id": 17})
        self.assertEqual(receipt["outcome"], "applied")
        self.assertEqual(effects, [True])
        self.assertEqual(len(client.await_args_list), 2)
        for called in client.await_args_list:
            request = called.args[0]
            self.assertIsInstance(request, messages.DeleteHistoryRequest)
            self.assertEqual(request.max_id, 17)
            self.assertFalse(request.revoke)
