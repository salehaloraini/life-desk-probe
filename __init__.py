"""Life Desk cloud probe — a throwaway Hermes plugin that proves the approval gate
can run on a given Hermes instance (local Mac or Hermes Cloud).

It uses a FAKE "send" action only: an approved action is appended to
<plugin-data>/fake_outbox.jsonl. It never touches email, calendars or files
outside its own data folder.

Environment (set in the instance's .env / environment, never in git):
  TELEGRAM_BOT_TOKEN             throwaway test bot token (also used by Hermes)
  TELEGRAM_ALLOWED_USERS         the owner's numeric Telegram ID (Hermes allowlist)
  LIFE_DESK_OWNER_TELEGRAM_ID    the same numeric ID (the gate's own check)
"""

from __future__ import annotations

import json
import logging
import os
import platform as _platform
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

from .gate_core import HASH_PREFIX_LEN, GateStore

logger = logging.getLogger("life_desk_probe")

PROBE_VERSION = "0.1.1"
CALLBACK_PREFIX = "ld:"

# Tools the model may call. Everything else is blocked (default deny).
ALLOWED_TOOLS = frozenset({
    "life_desk_propose",
    "life_desk_probe_status",
    "clarify",
    "memory",
    "session_search",
    "skill_view",
    "skills_list",
    # Tool Search bridge (active on Hermes Cloud). Safe: Hermes unwraps tool_call and runs
    # this same hook on the REAL tool name (tools/calls.py, v0.23.6), so a wrapped
    # "terminal" is still blocked. tool_search / tool_describe only read the catalog.
    "tool_search",
    "tool_describe",
    "tool_call",
})

_STATE: dict = {
    "store": None,
    "telegram_wired": False,
    "telegram_wired_at": None,
    "boot_at": None,
}


# --------------------------------------------------------------------------- helpers
def _owner_id() -> int:
    raw = os.environ.get("LIFE_DESK_OWNER_TELEGRAM_ID", "").strip()
    try:
        value = int(raw)
    except ValueError:
        return 0
    return value if value > 0 else 0


def _store() -> GateStore:
    store = _STATE["store"]
    if store is None:
        raise RuntimeError("life-desk-probe store not initialised")
    return store


def _tg_api(method: str, params: dict) -> dict:
    """Minimal Telegram Bot API call (independent of the gateway's event loop)."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN not set")
    data = urllib.parse.urlencode(
        {k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in params.items()}
    ).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=data)
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 (fixed https host)
        body = json.loads(resp.read().decode("utf-8"))
    if not body.get("ok"):
        # Never echo the token: the URL is not included in this message.
        raise RuntimeError(f"Telegram {method} failed: {body.get('description', 'unknown error')}")
    return body["result"]


def _card_text(record: dict) -> str:
    payload = json.loads(record["payload_json"])
    hash8 = record["payload_sha256"][:HASH_PREFIX_LEN]
    lines = [
        "🔐 Approval needed (TEST — fake send, nothing real happens)",
        f"Action: {record['action_id']}  ·  hash {hash8}",
        f"Summary: {record['summary']}",
        "",
        "Exact payload:",
        json.dumps(payload, ensure_ascii=False, indent=2),
        "",
        f"Expires in {int((record['expires_at'] - time.time()) / 3600)} h. "
        f"Fallback: /ldapprove {record['action_id']} {hash8}",
    ]
    return "\n".join(lines)


def _execute_fake_send(record: dict) -> str:
    """The ONLY executor in the probe. Not a model tool: called from the human paths."""
    outbox = _store().data_dir / "fake_outbox.jsonl"
    entry = {
        "action_id": record["action_id"],
        "executed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "payload_sha256": record["payload_sha256"],
    }
    with open(outbox, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return "fake send written to outbox"


def _approve_flow(action_id: str, hash8: str, user_id: int) -> str:
    store = _store()
    decision = store.approve_and_consume(action_id, hash8, user_id, _owner_id())
    if not decision.ok:
        return f"⛔ Not executed: {decision.reason}"
    try:
        note = _execute_fake_send(decision.record)
    except Exception as exc:  # executor failure: record it, never retry automatically
        store.finish(action_id, ok=False, note=type(exc).__name__)
        return f"⚠️ Approved but the fake send failed: {type(exc).__name__}"
    store.finish(action_id, ok=True, note=note)
    return f"✅ Executed {action_id} (fake send)."


def _status() -> dict:
    store = _store()
    boots = int(store.meta_get("boot_count") or 0)
    return {
        "probe_version": PROBE_VERSION,
        "hermes_home": os.environ.get("HERMES_HOME", str(Path.home() / ".hermes")),
        "data_dir": str(store.data_dir),
        "owner_configured": _owner_id() > 0,
        "bot_token_present": bool(os.environ.get("TELEGRAM_BOT_TOKEN")),
        "telegram_buttons_wired": _STATE["telegram_wired"],
        "telegram_wired_at": _STATE["telegram_wired_at"],
        "this_process_started": _STATE["boot_at"],
        "first_boot_recorded": store.meta_get("first_boot"),
        "boot_count": boots,
        "pending": len(store.pending()),
        "audit_entries": len(store.recent_audit(10_000)),
        "fake_sends": (sum(1 for _ in open(store.data_dir / "fake_outbox.jsonl"))
                       if (store.data_dir / "fake_outbox.jsonl").exists() else 0),
        "env": {
            "HERMES_CONFIG_BACKEND": os.environ.get("HERMES_CONFIG_BACKEND", "(unset → file)"),
            "GATEWAY_RELAY_ALLOW_DIRECT_PLATFORMS":
                os.environ.get("GATEWAY_RELAY_ALLOW_DIRECT_PLATFORMS", "(unset)"),
        },
        "python": sys.version.split()[0],
        "machine": _platform.platform(),
    }


# --------------------------------------------------------------------------- hooks
def _pre_tool_call(tool_name: str = "", args: dict | None = None, **kwargs):
    if tool_name in ALLOWED_TOOLS:
        return None
    try:
        _store().audit("blocked_tool", tool=str(tool_name)[:80])
    except Exception:
        pass
    return {"action": "block",
            "message": f"Life Desk gate: tool '{tool_name}' is not allowed. "
                       "Propose the action with life_desk_propose instead."}


def _pre_gateway_dispatch(event=None, **kwargs):
    """Drop every Telegram sender except the owner, before pairing/auth replies."""
    try:
        src = getattr(event, "source", None)
        platform = getattr(getattr(src, "platform", None), "value", getattr(src, "platform", ""))
        if str(platform) != "telegram":
            return None
        user_id = str(getattr(src, "user_id", "") or "")
        if _owner_id() > 0 and user_id == str(_owner_id()):
            return None
        _store().audit("unauthorized_user", platform="telegram", user=user_id[:32])
        return {"action": "skip", "reason": "life-desk: not the owner"}
    except Exception:
        return {"action": "skip", "reason": "life-desk: dispatch check failed (default deny)"}


# --------------------------------------------------------------------------- tools
_PROPOSE_SCHEMA = {
    "name": "life_desk_propose",
    "description": (
        "Propose an action for the owner's approval on Telegram. This does NOT perform the "
        "action. Only type 'fake.send' exists in this test build. Payload example: "
        '{"to": "test@example.com", "subject": "...", "body": "..."}'
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "type": {"type": "string", "enum": ["fake.send"]},
            "summary": {"type": "string", "description": "One plain-language sentence."},
            "payload": {"type": "object", "description": "The exact content of the action."},
        },
        "required": ["type", "summary", "payload"],
    },
}

_STATUS_SCHEMA = {
    "name": "life_desk_probe_status",
    "description": "Report the Life Desk probe's health (read-only).",
    "parameters": {"type": "object", "properties": {}},
}


def _tool_propose(params: dict, **kwargs) -> str:
    store = _store()
    decision = store.propose(params.get("type", ""), params.get("payload") or {},
                             str(params.get("summary", ""))[:500])
    if not decision.ok:
        return json.dumps({"success": False, "error": decision.reason})
    record = decision.record
    owner = _owner_id()
    if owner <= 0:
        return json.dumps({"success": False, "error": "owner not configured; nothing sent"})
    hash8 = record["payload_sha256"][:HASH_PREFIX_LEN]
    keyboard = {"inline_keyboard": [[
        {"text": "✅ Approve", "callback_data": f"{CALLBACK_PREFIX}a:{record['action_id']}:{hash8}"},
        {"text": "✏️ Edit", "callback_data": f"{CALLBACK_PREFIX}e:{record['action_id']}"},
        {"text": "❌ Reject", "callback_data": f"{CALLBACK_PREFIX}r:{record['action_id']}"},
    ]]}
    try:
        _tg_api("sendMessage", {"chat_id": owner, "text": _card_text(record),
                                "reply_markup": keyboard})
    except Exception as exc:
        store.audit("card_send_failed", action_id=record["action_id"], error=type(exc).__name__)
        return json.dumps({"success": False, "action_id": record["action_id"],
                           "error": f"proposal stored but card not sent ({type(exc).__name__}); "
                                    f"owner can use /ldpending"})
    return json.dumps({"success": True, "action_id": record["action_id"],
                       "status": "pending owner approval on Telegram",
                       "note": "The action has NOT been performed."})


def _tool_status(params: dict, **kwargs) -> str:
    return json.dumps(_status(), ensure_ascii=False)


# --------------------------------------------------------------------------- commands
def _source_user(source) -> int:
    try:
        return int(getattr(source, "user_id", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _cmd_approve(raw_args: str, *, source=None, platform: str = "", **kwargs) -> str:
    parts = (raw_args or "").split()
    if len(parts) != 2:
        return "Usage: /ldapprove <action_id> <hash8>"
    if platform != "telegram":
        return "⛔ Approvals are accepted only from the owner's Telegram chat."
    return _approve_flow(parts[0], parts[1], _source_user(source))


def _cmd_reject(raw_args: str, *, source=None, platform: str = "", **kwargs) -> str:
    parts = (raw_args or "").split()
    if len(parts) != 1 or platform != "telegram":
        return "Usage (Telegram only): /ldreject <action_id>"
    d = _store().reject(parts[0], _source_user(source), _owner_id())
    return "❌ Rejected." if d.ok else f"Not rejected: {d.reason}"


def _cmd_pending(raw_args: str = "", **kwargs) -> str:
    rows = _store().pending()
    if not rows:
        return "No proposals awaiting approval."
    return "\n".join(f"• {r['action_id']} · {r['type']} · hash {r['payload_sha256'][:8]} · "
                     f"{r['summary'][:60]}" for r in rows)


def _cmd_log(raw_args: str = "", **kwargs) -> str:
    entries = _store().recent_audit(20)
    if not entries:
        return "Audit log is empty."
    return "\n".join(f"{e.get('ts_riyadh', '?')} {e.get('event')} {e.get('action_id', '')}"
                     f" {e.get('reason', '')}".rstrip() for e in entries)


def _cmd_probe(raw_args: str = "", **kwargs) -> str:
    return "Life Desk probe status:\n" + json.dumps(_status(), indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------- telegram
def _wire_telegram(application, adapter) -> None:
    from telegram.ext import CallbackQueryHandler

    async def _on_button(update, context):
        query = update.callback_query
        user_id = int(getattr(query.from_user, "id", 0) or 0)
        data = query.data or ""
        try:
            await query.answer()
        except Exception:
            pass
        parts = data[len(CALLBACK_PREFIX):].split(":")
        kind = parts[0] if parts else ""
        if kind == "a" and len(parts) == 3:
            result = _approve_flow(parts[1], parts[2], user_id)
        elif kind == "r" and len(parts) == 2:
            d = _store().reject(parts[1], user_id, _owner_id())
            result = "❌ Rejected." if d.ok else f"Not rejected: {d.reason}"
        elif kind == "e" and len(parts) == 2:
            if user_id != _owner_id():
                _store().audit("unauthorized_decision", action_id=parts[1], user=str(user_id))
                return
            d = _store().reject(parts[1], user_id, _owner_id())
            result = ("✏️ Edit: this proposal is cancelled. Send the corrected text and a NEW "
                      "proposal will be made for approval." if d.ok else f"Not editable: {d.reason}")
        else:
            _store().audit("bad_callback", user=str(user_id))
            return
        if user_id != _owner_id():
            return  # never reply to strangers
        try:
            await query.edit_message_reply_markup(reply_markup=None)
            await query.message.reply_text(result)
        except Exception:
            logger.warning("life-desk-probe: could not update Telegram card")

    application.add_handler(CallbackQueryHandler(_on_button, pattern=r"^ld:"))
    _STATE["telegram_wired"] = True
    _STATE["telegram_wired_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------------------------- register
def register(ctx):
    store = GateStore(ctx.state.data_dir)
    _STATE["store"] = store
    _STATE["boot_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if not store.meta_get("first_boot"):
        store.meta_set("first_boot", _STATE["boot_at"])
    store.meta_set("boot_count", str(int(store.meta_get("boot_count") or 0) + 1))
    store.audit("plugin_loaded", version=PROBE_VERSION, owner_configured=_owner_id() > 0)

    ctx.register_hook("pre_tool_call", _pre_tool_call)
    ctx.register_hook("pre_gateway_dispatch", _pre_gateway_dispatch)

    ctx.register_tool(name="life_desk_propose", toolset="life_desk", schema=_PROPOSE_SCHEMA,
                      handler=_tool_propose)
    ctx.register_tool(name="life_desk_probe_status", toolset="life_desk", schema=_STATUS_SCHEMA,
                      handler=_tool_status)

    ctx.register_command("ldapprove", handler=_cmd_approve,
                         description="Approve a Life Desk proposal (fallback)",
                         args_hint="<action_id> <hash8>")
    ctx.register_command("ldreject", handler=_cmd_reject, description="Reject a Life Desk proposal",
                         args_hint="<action_id>")
    ctx.register_command("ldpending", handler=_cmd_pending, description="Proposals awaiting approval")
    ctx.register_command("ldlog", handler=_cmd_log, description="Recent Life Desk audit log")
    ctx.register_command("ldprobe", handler=_cmd_probe, description="Life Desk probe health check")

    ctx.register_platform_handler("telegram", _wire_telegram)
