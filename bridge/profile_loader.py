"""Bind the two-profile gateway to the existing reviewed Passenger release."""
from dataclasses import replace
from importlib import import_module
from importlib.machinery import ModuleSpec
from importlib.util import module_from_spec, spec_from_file_location
import json
import re
import sys
from threading import Lock

from bridge.app import ReadAppConfig
from bridge.audit import AuditLog
from bridge.runtime import PrivateTelegramReferences


def create_profiles(private, release, primary, credentials, gate):
    if (release / "libs").is_dir():
        sys.path.insert(0, str(release / "libs"))
    package_name = "bridge._chatgpt_profiles"
    spec = ModuleSpec(package_name, loader=None, is_package=True)
    spec.submodule_search_locations = [str(release)]
    sys.modules[package_name] = module_from_spec(spec)
    router = import_module(package_name + ".profile_router")
    runtime_spec = spec_from_file_location("bridge._profile_runtime_composition", release / "runtime_composition.py")
    runtime = module_from_spec(runtime_spec)
    runtime_spec.loader.exec_module(runtime)
    forums = import_module(package_name + ".telegram_forums")
    adapter_spec = spec_from_file_location(
        "ops._chatgpt_phase_aware_write_adapter", release / "ops" / "phase_aware_write_adapter.py")
    adapter = module_from_spec(adapter_spec)
    sys.modules[adapter_spec.name] = adapter
    adapter_spec.loader.exec_module(adapter)
    writer_class = adapter.PhaseAwareTelegramWriteAdapter
    site_digest = router.read_owner_file(release / "sites-digest", 65).decode("ascii").strip()
    if re.fullmatch(r"[a-f0-9]{64}", site_digest) is None:
        raise ValueError("Invalid profile authorization configuration")

    profile_path = private / "credentials-elvis.json"
    profile_lock = Lock()
    profile_app = None
    primary_forum_app = None

    def primary_with_forums(environ, start_response):
        nonlocal primary_forum_app
        path = environ.get("PATH_INFO")
        if path not in forums.ROUTES and path not in {"/api/v1/files/send/preview", "/api/v1/files/send/commit"}:
            return primary(environ, start_response)
        with profile_lock:
            if primary_forum_app is None:
                primary_forum_app = forums.TelegramForums(runtime.build_production_application_from_env(writer_class=writer_class))
        return primary_forum_app(environ, start_response)

    def secondary():
        nonlocal profile_app
        with profile_lock:
            if profile_app is not None:
                return profile_app
            try:
                values = json.loads(router.read_owner_file(profile_path, 70_000))
                app_id = int(values["TG_API_ID"])
                digest = values["TG_API_HASH"]
                session = values["TG_SESSION_STRING"]
                signing_secret = values["BRIDGE_FILE_SIGNING_SECRET"]
                if (not 0 < app_id <= 2_147_483_647 or re.fullmatch(r"[a-fA-F0-9]{32}", digest) is None or
                        not 16 <= len(session) <= 65_536 or not session.isascii() or
                        not 24 <= len(signing_secret) <= 512 or
                        type(values["account_id"]) is not int or values["account_id"] == credentials["account_id"]):
                    return None
                base = ReadAppConfig.from_env()
                config = replace(base, private_root=private / "runtime-elvis", file_signing_secret=signing_secret,
                                 public_base_url=base.public_base_url + "/profiles/elvis")
                profile_app = runtime.build_production_application(
                    config, PrivateTelegramReferences(app_id, digest, session), writer_class=writer_class)
                profile_app = forums.TelegramForums(profile_app)
                return profile_app
            except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                return None

    return router.ProfileRouter(private=private, primary=primary_with_forums, secondary=secondary,
                                master=credentials["BRIDGE_TOKEN"], sites_digest=site_digest,
                                permitted_clients=gate["_permitted_clients"], routes=gate["_ROUTES"] | forums.ROUTES,
                                incident_audit=AuditLog(private / "chatgpt-incidents" / "audit.jsonl"))
