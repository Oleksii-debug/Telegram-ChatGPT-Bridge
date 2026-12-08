"""Route an authenticated, private bridge connection to one Telegram profile."""
from __future__ import annotations

import hashlib
import hmac
from html import escape
import json
import logging
import os
from pathlib import Path
import re
import stat
from tempfile import NamedTemporaryFile
import time
from urllib.parse import parse_qs, urlencode


PROFILES = {"oleksii": "Олексій", "elvis": "Елвіс Преслі"}
DEFAULT_PROFILE = "oleksii"
_PROFILE_POST = re.compile(r"/profiles/(current|oleksii|elvis)(/api/v1/[^?]+)")
_SITES_BEARER = re.compile(r"Bearer (tgbgpt_[a-f0-9]{64})")
_FILE_PREFIX = "/profiles/elvis/api/v1/files/"
_VOICE_PATH = re.compile(r"/profiles/(oleksii|elvis)/api/v1/voice/(play|stream)/([A-Za-z0-9_-]{1,160})")
_VOICE_MIME = {"audio/ogg", "audio/opus", "audio/mpeg", "audio/wav", "audio/mp4", "audio/webm"}
_INCIDENT_ID = re.compile(r"[A-Za-z0-9_.-]{1,80}")


def read_owner_file(path: Path, max_bytes: int) -> bytes:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
                stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or info.st_size > max_bytes):
            raise ValueError("private profile configuration is unsafe")
        return file.read(max_bytes + 1)


class ProfileRouter:
    def __init__(self, *, private, primary, secondary, master, sites_digest, permitted_clients, routes, incident_audit=None):
        self.preference = private / "active-telegram-profile"
        self._clients_path = private / "gpt_action_clients.json"
        self._primary = primary
        self._secondary = secondary
        self._master = "Bearer " + master
        self._sites_digest = sites_digest
        self._permitted_clients = permitted_clients
        self._routes = routes
        self._incident_audit = incident_audit

    def _record_incident(self, route, status, content):
        if self._incident_audit is None:
            return
        try:
            payload = json.loads(b"".join(content)) if isinstance(content, (tuple, list)) else {}
        except (ValueError, TypeError):
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        data = payload.get("data") or {}
        result = data.get("result") or {}
        error = payload.get("error") or {}
        codes = {entry["error_code"] for entry in data.get("transcripts", ())
                 if isinstance(entry.get("error_code"), str)}
        if result.get("complete") is False or result.get("outcome") in {"partially_deleted", "partially_cleared",
                                                                        "invitation_not_delivered"}:
            codes.add("partial_telegram_operation")
        if status >= 400:
            code = error.get("code")
            codes.add(code if isinstance(code, str) else "unstructured_error")
        request_id = payload.get("request_id")
        for code in sorted(codes):
            safe_code = code if _INCIDENT_ID.fullmatch(code) else "unstructured_error"
            fields = {"status": status, "route": route, "method": "POST", "error_code": safe_code}
            if isinstance(request_id, str) and _INCIDENT_ID.fullmatch(request_id):
                fields["request_id"] = request_id
            try:
                self._incident_audit.write("chatgpt_telegram_incident", **fields)
            except Exception:
                # The connector must preserve the original receipt even if the audit disk is unavailable.
                logging.getLogger(__name__).error("telegram_incident_persist_failed %s %d %s", route, status, safe_code)

    def _authorized(self, environ):
        header = environ.get("HTTP_AUTHORIZATION", "")
        if not isinstance(header, str) or not header.isascii():
            return False
        if hmac.compare_digest(header, self._master):
            return True
        match = _SITES_BEARER.fullmatch(header)
        if not match:
            return False
        digest = hashlib.sha256(match[1].encode("ascii")).hexdigest()
        if not hmac.compare_digest(digest, self._sites_digest):
            return False
        try:
            expiry = self._permitted_clients(self._clients_path).get(digest, 0)
        except (OSError, ValueError):
            return False
        return expiry > time.time()

    def _current(self):
        try:
            profile = read_owner_file(self.preference, 20).decode("ascii").strip()
        except FileNotFoundError:
            return DEFAULT_PROFILE
        if profile not in PROFILES:
            raise ValueError("invalid active profile")
        return profile

    def _select(self, profile):
        if profile not in PROFILES or self._app_for(profile) is None:
            return False
        with NamedTemporaryFile(dir=self.preference.parent, prefix=".telegram-profile-", delete=False) as file:
            temporary = Path(file.name)
            try:
                file.write(profile.encode("ascii"))
                file.flush()
                os.fsync(file.fileno())
                os.replace(temporary, self.preference)
            finally:
                temporary.unlink(missing_ok=True)
        return True

    @staticmethod
    def _response(start, status, *, data=None, code=None):
        body = {"ok": True, "data": data} if code is None else {"ok": False, "error": {"code": code}}
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        start(status, [("Content-Type", "application/json"), ("Cache-Control", "no-store"),
                       ("Content-Length", str(len(raw)))])
        return [raw]

    def _profile_status(self):
        return {"active": self._current(), "profiles": [
            {"id": profile, "name": name, "connected": self._app_for(profile) is not None}
            for profile, name in PROFILES.items()
        ]}

    def _app_for(self, profile):
        return self._primary if profile == DEFAULT_PROFILE else self._secondary()

    def _voice(self, environ, start, match):
        profile, action, ref = match.groups()
        try:
            query = parse_qs(environ.get("QUERY_STRING", ""), max_num_fields=2, strict_parsing=True)
        except ValueError:
            query = {}
        if (set(query) != {"exp", "sig"} or len(query["exp"]) != 1 or len(query["sig"]) != 1 or
                not re.fullmatch(r"[0-9]{1,18}", query["exp"][0]) or
                not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", query["sig"][0])):
            return self._response(start, "404 Not Found", code="not_found")
        app = self._app_for(profile)
        if app is None:
            return self._response(start, "404 Not Found", code="not_found")
        original = {}

        def collect(status, headers, exc_info=None):
            original.update(status=status, headers=headers)

        content = app({**environ, "PATH_INFO": f"/api/v1/files/{ref}", "HTTP_AUTHORIZATION": ""}, collect)
        kind = next((value for name, value in original["headers"] if name.lower() == "content-type"), "")
        playable = original["status"] == "200 OK" and kind in _VOICE_MIME
        if playable and action == "stream":
            headers = [(name, value) for name, value in original["headers"] if name.lower() != "content-disposition"]
            start("200 OK", [*headers, ("Content-Disposition", "inline")])
            return content
        # The file iterator may own an open descriptor before its first read.
        try:
            next(iter(content), None)
        finally:
            if hasattr(content, "close"):
                content.close()
        if not playable:
            return self._response(start, "404 Not Found", code="not_found")
        suffix = escape(urlencode({key: values[0] for key, values in query.items()}), quote=True)
        source = f"../stream/{ref}?{suffix}"
        html = ("<!doctype html><html lang=uk><meta charset=utf-8>"
                "<meta name=viewport content='width=device-width, initial-scale=1'>"
                "<title>Голосове повідомлення Telegram</title><main><h1>Голосове повідомлення Telegram</h1>"
                f'<audio controls preload="metadata" aria-label="Голосове повідомлення" src="{source}"></audio>'
                f'<p><a href="{source}" download="telegram-voice">Завантажити оригінал</a></p></main></html>').encode()
        start("200 OK", [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(html))),
                         ("Cache-Control", "private, no-store"), ("X-Content-Type-Options", "nosniff"),
                         ("Referrer-Policy", "no-referrer"),
                         ("Content-Security-Policy", "default-src 'none'; media-src 'self'; frame-ancestors 'none'")])
        return [html]

    def __call__(self, environ, start):
        path = environ.get("PATH_INFO", "")
        method = environ.get("REQUEST_METHOD")
        if method == "GET" and (voice := _VOICE_PATH.fullmatch(path)):
            return self._voice(environ, start, voice)
        if method == "GET" and path.startswith(_FILE_PREFIX):
            app = self._secondary()
            if app is not None:
                return app({**environ, "PATH_INFO": path.removeprefix("/profiles/elvis")}, start)
        if method != "POST" or not self._authorized(environ):
            return self._response(start, "404 Not Found", code="not_found")

        try:
            if path == "/profiles/list":
                return self._response(start, "200 OK", data=self._profile_status())
            if path == "/profiles/select":
                length = int(environ.get("CONTENT_LENGTH") or 0)
                if not 0 < length <= 128:
                    raise ValueError("invalid profile request size")
                body = json.loads(environ["wsgi.input"].read(length))
                if not isinstance(body, dict) or set(body) != {"account"} or not isinstance(body["account"], str):
                    raise ValueError("invalid profile request")
                if not self._select(body["account"]):
                    return self._response(start, "409 Conflict", code="telegram_profile_unavailable")
                return self._response(start, "200 OK", data={**self._profile_status(), "active": body["account"]})

            match = _PROFILE_POST.fullmatch(path)
            if not match or match[2] not in self._routes:
                return self._response(start, "404 Not Found", code="not_found")
            profile = self._current() if match[1] == "current" else match[1]
            app = self._app_for(profile)
            if app is None:
                return self._response(start, "409 Conflict", code="telegram_profile_unavailable")
        except (OSError, ValueError):
            return self._response(start, "400 Bad Request", code="invalid_profile_request")

        response_status = 500

        def identify(status, headers, exc_info=None):
            nonlocal response_status
            response_status = int(status.partition(" ")[0])
            return start(status, [*headers, ("X-Telegram-Bridge-Account", profile)], exc_info)

        route = f"/profiles/{profile}{match[2]}"
        try:
            response = app({**environ, "PATH_INFO": match[2], "HTTP_AUTHORIZATION": self._master}, identify)
        except Exception:
            self._record_incident(route, 500, [])
            raise
        if response_status >= 400 or match[2].endswith(("/commit", "/transcribe")):
            self._record_incident(route, response_status, response)
        return response
