import asyncio
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from bridge import telegram_forums as forums
from bridge.errors import BridgeError
from bridge.storage import FileRecordStore


class ForumTests(unittest.IsolatedAsyncioTestCase):
    async def test_exact_bulk_preview_allows_incoming_private_messages(self):
        from telethon.tl.types import Message, PeerUser, User

        user = User(id=76)
        messages = [Message(id=41, peer_id=PeerUser(76), out=True),
                    Message(id=42, peer_id=PeerUser(76), out=False)]
        client = AsyncMock()
        client.get_messages.return_value = messages
        fingerprint, rows = await forums._bulk_delete_snapshot(client, user, None, [41, 42])
        self.assertEqual(len(fingerprint), 64)
        self.assertEqual(set(rows), {41, 42})

    async def test_native_transcription_waits_only_for_matching_update(self):
        from telethon.tl.functions.messages import TranscribeAudioRequest
        from telethon.tl.types import PeerUser, UpdateTranscribedAudio, User
        from telethon.tl.types.messages import TranscribedAudio
        from unittest.mock import Mock

        client = AsyncMock()
        handler = None

        def capture(callback, event):
            nonlocal handler
            handler = callback

        async def transcribe(request):
            self.assertIsInstance(request, TranscribeAudioRequest)
            await handler(UpdateTranscribedAudio(PeerUser(77), 42, 42, "Wrong peer"))
            await handler(UpdateTranscribedAudio(PeerUser(76), 42, 43, "Wrong transcription"))
            await handler(UpdateTranscribedAudio(PeerUser(76), 42, 42, "Final"))
            return TranscribedAudio(42, "Partial", pending=True)

        client.add_event_handler = Mock(side_effect=capture)
        client.remove_event_handler = Mock()
        client.side_effect = transcribe
        result = await forums._native_transcription(client, User(id=76), 42, wait=1)
        self.assertEqual(result["text"], "Final")
        self.assertFalse(result["pending"])
        client.remove_event_handler.assert_called_once_with(handler)

    async def test_large_document_uses_the_full_telegram_part_size(self):
        from bridge.backend import TelethonReadBackend

        size = 80 * 1024 * 1024
        document = object()
        client = SimpleNamespace(get_entity=AsyncMock(return_value=SimpleNamespace(id=1)),
            get_messages=AsyncMock(return_value=SimpleNamespace(document=document)), download_file=AsyncMock())
        backend = TelethonReadBackend(client_factory=lambda: client)
        with patch.object(backend, '_media_records', return_value=[SimpleNamespace(size=size, file_ref='tg_test')]), \
             patch('bridge.backend.os.path.getsize', return_value=size):
            result = await asyncio.to_thread(backend.download_media, chat='1', message_id=1,
                                             file_ref='tg_test', destination='private-path')
        self.assertEqual(result, {'path': 'private-path'})
        client.download_file.assert_awaited_once_with(document, file='private-path', part_size_kb=512, file_size=size)

    async def test_numbered_supergroup_reply_requires_the_same_marked_peer(self):
        from ops.telegram_write_adapter import TelegramContractError, TelegramWriteAdapter
        from telethon.tl.types import ChannelForbidden, Message, PeerChannel, PeerChat, User
        from telethon.utils import get_peer_id

        writer = object.__new__(TelegramWriteAdapter)
        group = ChannelForbidden(id=76, access_hash=1, title='Test group', megagroup=True)
        client = SimpleNamespace(get_entity=AsyncMock(side_effect=ValueError), get_messages=AsyncMock())

        async def dialogs(*, limit):
            yield SimpleNamespace(entity=User(id=76, first_name='Unrelated peer'))
            yield SimpleNamespace(entity=group)

        client.iter_dialogs = dialogs
        self.assertIs(await writer._resolve(client, str(get_peer_id(group))), group)
        client.get_messages.return_value = Message(id=17, peer_id=PeerChannel(76), message='Original')
        self.assertEqual(await writer._validate_reply(client, group, 17), 17)
        client.get_messages.return_value = Message(id=17, peer_id=PeerChat(76), message='Unrelated')
        with self.assertRaises(TelegramContractError) as wrong:
            await writer._validate_reply(client, group, 17)
        self.assertEqual(wrong.exception.code, 'reply_target_chat_mismatch')

    def test_zero_count_uses_only_known_incoming_messages_after_the_read_marker(self):
        topic = SimpleNamespace(id=21, title="Requested", unread_count=0, read_inbox_max_id=45, top_message=49)
        incoming = SimpleNamespace(id=48, out=False, message="")
        outgoing = SimpleNamespace(id=49, out=True, message="Sent")
        old = SimpleNamespace(id=45, out=False, message="Read")
        service = SimpleNamespace(id=47, out=False, action=object())
        result = forums._topic_info(topic, (incoming, outgoing, old, service))
        self.assertEqual(result["unread"], 1)
        self.assertTrue(result["unread_is_lower_bound"])
        self.assertEqual(forums._topic_info(topic, (outgoing, old, service))["unread"], 0)
        topic.unread_count = 8
        reported = forums._topic_info(topic, (incoming,))
        self.assertEqual(reported["unread"], 8)
        self.assertFalse(reported["unread_is_lower_bound"])

    async def test_exact_topic_reports_unread_and_refuses_closed_write(self):
        selected = SimpleNamespace(id=21, title="Requested", unread_count=7, top_message=42, closed=True)
        other = SimpleNamespace(id=22, title="Other", unread_count=5)
        group = SimpleNamespace(forum=True)
        with patch.object(forums, "_topic_request", AsyncMock(return_value=SimpleNamespace(topics=[other, selected]))):
            self.assertEqual(forums._topic_info(await forums._exact_topic(None, group, 21))["unread"], 7)
            with self.assertRaises(BridgeError):
                await forums._exact_topic(None, group, 21, writing=True)
            with self.assertRaises(BridgeError):
                await forums._exact_topic(None, group, 23)

    async def test_exact_group_resolution_refuses_duplicate_titles(self):
        group = SimpleNamespace(forum=True)

        async def dialogs(*, limit):
            yield SimpleNamespace(name=" Музиканти ", entity=group)
            yield SimpleNamespace(name="музиканти", entity=group)

        with self.assertRaises(BridgeError) as caught:
            await forums._resolve_exact(SimpleNamespace(iter_dialogs=dialogs), "музиканти", forum=True)
        self.assertEqual(caught.exception.code, "telegram_chat_ambiguous")

    async def test_hiding_attribution_is_telegram_protocol_option(self):
        source = SimpleNamespace(id=14, noforwards=False)
        destination = SimpleNamespace(id=15)
        client = AsyncMock()
        client.get_messages.return_value = [SimpleNamespace(id=23)]
        client._get_response_message = lambda request, response, peer: [SimpleNamespace(id=51)]

        class Writer:
            async def _with_client_phase(self, operation):
                return await operation(client, lambda: None)

        application = object.__new__(forums.TelegramForums)
        application.writer = Writer()
        options = {"target": "15/0/1", "source": "14", "message_ids": [23]}
        from telethon.tl.types import InputPeerUser
        with patch.object(forums, "_resolve_exact", AsyncMock(side_effect=[destination, source])), \
             patch.object(forums, "_marked_id", side_effect=lambda peer: str(peer.id)), \
             patch("telethon.utils.get_input_peer", side_effect=lambda peer: InputPeerUser(peer.id, 0)):
            result = await asyncio.to_thread(application._execute, "FORWARD", options)
        request = client.await_args.args[0]
        self.assertIs(request.drop_author, True)
        self.assertEqual(request.id, [23])
        self.assertEqual(result["message_ids"], [51])

    async def test_history_page_keeps_pagination_past_outgoing_messages(self):
        async def rows():
            for mid, outgoing in [(57, False), (56, True), (55, True), (54, False)]:
                yield SimpleNamespace(id=mid, out=outgoing)

        items, cursor = await forums._history_page(rows(), limit=1, include=lambda row: not row.out)
        self.assertEqual([row.id for row in items], [57])
        self.assertEqual(cursor, 57)

    async def test_empty_voice_page_keeps_cursor_until_search_is_exhausted(self):
        async def rows():
            for identifier in (107, 106, 105):
                yield SimpleNamespace(id=identifier, voice=None)

        self.assertEqual(await forums._history_page(rows(), limit=1, include=lambda row: bool(row.voice),
                                                     scan_limit=3), ([], 105))
        self.assertEqual(await forums._history_page(rows(), limit=1, include=lambda row: bool(row.voice),
                                                     scan_limit=4), ([], None))

    async def test_exact_private_deletion_preserves_selected_scope_and_requires_readback(self):
        from telethon.tl.functions.messages import DeleteMessagesRequest
        from telethon.tl.types import Message, PeerUser, User

        user = User(id=76, first_name='Synthetic Peer')
        row = Message(id=42, peer_id=PeerUser(76), message='Disposable test row')
        application = object.__new__(forums.TelegramForums)
        for scope, expected in (('for_me', False), ('for_everyone', True)):
            client = AsyncMock()
            client.get_messages.side_effect = [row, row, None]
            _, _, fingerprint = await forums._deletion_target(client, user, 42, None, scope)
            boundaries = []

            class Writer:
                async def _with_client_phase(self, operation):
                    return await operation(client, lambda: boundaries.append(True))

            application.writer = Writer()
            payload = {'target': '76', 'message_id': 42, 'topic_id': None, 'scope': scope,
                       'expected_message_sha256': fingerprint}
            with patch.object(forums, '_resolve_exact', AsyncMock(return_value=user)):
                result = await asyncio.to_thread(application._execute_delete, payload)
            request = client.await_args.args[0]
            self.assertIsInstance(request, DeleteMessagesRequest)
            self.assertIs(request.revoke, expected)
            self.assertEqual(request.id, [42])
            self.assertEqual(boundaries, [True])
            self.assertEqual(result['scope'], scope)
            self.assertEqual(client.get_messages.await_count, 3)

    async def test_mass_deletion_batches_thousands_and_reports_partial_outcomes(self):
        from datetime import datetime, timezone
        from telethon.tl.functions.channels import DeleteMessagesRequest
        from telethon.tl.types import Channel, ChatPhotoEmpty, Message, PeerChannel

        now = datetime.now(timezone.utc)
        chat = Channel(42, 'Synthetic group', ChatPhotoEmpty(), now, megagroup=True, access_hash=123)
        ids = list(range(1, 2201))
        rows = {mid: Message(id=mid, peer_id=PeerChannel(42), message='Repeated', date=now, out=True) for mid in ids}
        fingerprint = forums._bulk_delete_fingerprint(chat, None, ids, rows)

        for fail_at in (None, 3):
            remaining = rows.copy()
            requests, effects = [], []

            class Client:
                async def get_messages(self, entity, *, ids):
                    return [remaining.get(mid) for mid in ids]

                async def __call__(self, request):
                    self_test.assertIsInstance(request, DeleteMessagesRequest)
                    requests.append(request.id)
                    if len(requests) == fail_at:
                        raise TimeoutError
                    for mid in request.id:
                        remaining.pop(mid)

            self_test = self

            class Writer:
                config = SimpleNamespace(request_timeout_seconds=30)

                async def _with_client_phase(self, operation):
                    return await operation(Client(), lambda: effects.append(True))

            application = object.__new__(forums.TelegramForums)
            application.writer = Writer()
            payload = {'target': forums._marked_id(chat), 'topic_id': None, 'message_ids': ids,
                       'scope': 'for_everyone', 'expected_batch_sha256': fingerprint}
            with patch.object(forums, '_resolve_exact', AsyncMock(return_value=chat)):
                result = await asyncio.to_thread(application._execute_delete, payload)
            self.assertTrue(all(len(batch) <= 100 for batch in requests))
            self.assertEqual(len(requests), len(effects))
            self.assertEqual(set(remaining), set(ids[result['confirmed_count']:]))
            self.assertEqual((result['confirmed_count'], result['remaining_count'], result['unknown_count'], result['complete']),
                             (200, 1900, 100, False) if fail_at else (2200, 0, 0, True))

        rows[1].out = False
        with self.assertRaises(BridgeError) as error:
            forums._bulk_delete_fingerprint(chat, None, ids, rows)
        self.assertEqual(error.exception.code, 'delete_forbidden')

    async def test_delete_rejects_foreign_peer_and_refuses_local_group_escalation(self):
        from telethon.tl.types import Message, PeerUser, User

        user = User(id=76, first_name='Synthetic Peer')
        client = AsyncMock()
        client.get_messages.return_value = Message(id=42, peer_id=PeerUser(77), message='Another chat')
        with self.assertRaises(BridgeError) as cross_chat:
            await forums._deletion_target(client, user, 42, None, 'for_everyone')
        self.assertEqual(cross_chat.exception.code, 'delete_target_not_found')
        with self.assertRaises(BridgeError) as local_group:
            await forums._deletion_target(client, SimpleNamespace(), 42, None, 'for_me')
        self.assertEqual(local_group.exception.code, 'delete_self_unavailable')
        self.assertEqual(client.get_messages.await_count, 1)

    async def test_topic_reply_pins_the_message_and_the_topic(self):
        from telethon.tl.types import InputPeerChannel

        group = SimpleNamespace(id=14)
        client = AsyncMock()
        client.get_messages.return_value = SimpleNamespace(
            id=23, reply_to=SimpleNamespace(reply_to_top_id=15, reply_to_msg_id=20)
        )
        client._get_response_message = lambda request, response, peer: SimpleNamespace(id=51)

        class Writer:
            async def _with_client_phase(self, operation):
                return await operation(client, lambda: None)

        application = object.__new__(forums.TelegramForums)
        application.writer = Writer()
        with patch.object(forums, "_resolve_exact", AsyncMock(return_value=group)), \
             patch.object(forums, "_marked_id", return_value="-1000000000014"), \
             patch.object(forums, "_exact_topic", AsyncMock()), \
             patch("telethon.utils.get_input_peer", return_value=InputPeerChannel(14, 0)):
            payload = {"target": "-1000000000014/15/0/23", "text": "Відповідь"}
            result = await asyncio.to_thread(application._execute, "SEND", payload)
            with self.assertRaises(forums.TelegramContractError):
                await asyncio.to_thread(application._execute, "SEND", {**payload, "target": "-1000000000014/16/0/23"})
        request = client.await_args.args[0]
        self.assertEqual(request.reply_to.reply_to_msg_id, 23)
        self.assertEqual(request.reply_to.top_msg_id, 15)
        self.assertEqual(client.await_count, 1)
        self.assertEqual(result["reply_to_message_id"], 23)


class AttachmentTests(unittest.TestCase):
    def test_private_import_registers_and_deduplicates_file(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            store = FileRecordStore(root / "files.sqlite3", root / "files")
            application = object.__new__(forums.TelegramForums)
            application.read = SimpleNamespace(files=store, _ensure_storage=lambda: None)
            content = b"safe attachment test"
            env = {
                "CONTENT_LENGTH": str(len(content)), "CONTENT_TYPE": "application/octet-stream",
                "HTTP_X_BRIDGE_NAME": "sample.txt", "HTTP_X_BRIDGE_MIME_TYPE": "text/plain",
            }
            one = application._import_file({**env, "wsgi.input": io.BytesIO(content)})
            two = application._import_file({**env, "wsgi.input": io.BytesIO(content)})
            self.assertEqual(one, two)
            self.assertEqual(Path(store.get(one["file_ref"]).path).read_bytes(), content)
            self.assertEqual(len(list(store.root.iterdir())), 1)


if __name__ == "__main__":
    unittest.main()
