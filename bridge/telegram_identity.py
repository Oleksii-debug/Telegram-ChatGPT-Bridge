"""Resolve a numeric Telegram peer without dropping its user, group or channel type."""
from typing import Any


def marked_peer(peer: Any) -> int | None:
    if peer is None:
        return None
    try:
        from telethon.utils import get_peer_id
        return get_peer_id(peer)
    except (ImportError, AttributeError, TypeError, ValueError):
        return None


async def find_marked_dialog(client, peer_id: int, limit: int):
    dialogs = getattr(client, 'iter_dialogs', None)
    if not callable(dialogs):
        return None
    iterator = dialogs(limit=limit)
    if not hasattr(iterator, '__aiter__'):
        return None
    async for dialog in iterator:
        if marked_peer(dialog.entity) == peer_id:
            return dialog.entity
    return None
