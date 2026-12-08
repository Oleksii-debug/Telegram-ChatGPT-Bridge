import hashlib
import io
import json
from pathlib import Path
import tempfile
import time
import unittest

from profile_router import ProfileRouter
from unittest.mock import Mock


class ProfilesTest(unittest.TestCase):
    def setUp(self):
        self.root = self.enterContext(tempfile.TemporaryDirectory())
        self.sites = "tgbgpt_" + "a" * 64
        self.old = "tgbgpt_" + "b" * 64
        digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
        self.clients = {digest(value): time.time() + 300 for value in (self.sites, self.old)}
        self.elvis = True

        def app(label):
            def request(environ, start):
                start("200 OK", [])
                return [json.dumps({"app": label, "path": environ["PATH_INFO"]}).encode()]
            return request

        self.router = ProfileRouter(private=Path(self.root), primary=app("primary"),
                                    secondary=lambda: app("secondary") if self.elvis else None,
                                    master="development-master", sites_digest=digest(self.sites),
                                    permitted_clients=lambda _: self.clients,
                                    routes={"/api/v1/dialogs/list"})

    def ask(self, path, content=None, *, token=None, method="POST"):
        body = json.dumps(content or {}).encode()
        env = {"REQUEST_METHOD": method, "PATH_INFO": path, "CONTENT_LENGTH": str(len(body)),
               "HTTP_AUTHORIZATION": "Bearer " + (self.sites if token is None else token),
               "wsgi.input": io.BytesIO(body)}
        state = {}

        def start(status, headers, exc_info=None):
            state.update(status=status, headers=dict(headers))

        state["payload"] = json.loads(b"".join(self.router(env, start)))
        return state

    def test_switch_persists_but_explicit_request_pins_profile(self):
        current = "/profiles/current/api/v1/dialogs/list"
        self.assertEqual(self.ask(current)["headers"]["X-Telegram-Bridge-Account"], "oleksii")
        self.assertEqual(self.ask("/profiles/select", {"account": "elvis"})["payload"]["data"]["active"], "elvis")
        self.assertEqual(self.ask(current)["payload"]["app"], "secondary")
        self.assertEqual(self.ask("/profiles/oleksii/api/v1/dialogs/list")["payload"]["app"], "primary")
        self.assertEqual(self.ask(current)["payload"]["app"], "secondary")

    def test_old_client_and_unknown_route_cannot_access_profiles(self):
        self.assertEqual(self.ask("/profiles/list", token=self.old)["status"], "404 Not Found")
        self.assertEqual(self.ask("/profiles/elvis/api/v1/unregistered")["status"], "404 Not Found")
        self.clients.clear()
        self.assertEqual(self.ask("/profiles/list")["status"], "404 Not Found")

    def test_incident_retains_operation_and_request_id_without_private_payload(self):
        def failure(environ, start):
            start("409 Conflict", [])
            return [b'{"request_id":"case-417","error":{"code":"delete_forbidden","message":"private text"}}']

        self.router._primary = failure
        self.router._incident_audit = Mock()
        path = "/profiles/oleksii/api/v1/dialogs/list"
        self.assertEqual(self.ask(path)["status"], "409 Conflict")
        self.router._incident_audit.write.assert_called_once_with(
            "chatgpt_telegram_incident", request_id="case-417", status=409, route=path,
            method="POST", error_code="delete_forbidden")

    def test_missing_profile_does_not_redirect_to_other_account(self):
        self.elvis = False
        select = self.ask("/profiles/select", {"account": "elvis"})
        self.assertEqual(select["status"], "409 Conflict")
        self.assertEqual(self.ask("/profiles/elvis/api/v1/dialogs/list")["status"], "409 Conflict")
        self.assertEqual(self.ask("/profiles/list")["payload"]["data"]["active"], "oleksii")

    def test_download_path_routes_to_isolated_signature_verifier(self):
        path = "/profiles/elvis/api/v1/files/file-ref"
        row = self.ask(path, token="", method="GET")
        self.assertEqual(row["payload"], {"app": "secondary", "path": "/api/v1/files/file-ref"})


if __name__ == "__main__":
    unittest.main()
