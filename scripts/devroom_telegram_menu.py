"""Shared private-chat command catalog and Telegram menu registration."""
from __future__ import annotations

import hashlib
from html import escape
import json

from devroom_telegram_api import TelegramError

# name, description, argument hint, authorization, handler
COMMANDS = (
    ("start", "Bắt đầu sử dụng bot hoặc ghép nối tài khoản", "[mã]", "pair_or_owner", "help"),
    ("help", "Hướng dẫn sử dụng và danh sách lệnh", "", "owner", "help"),
    ("projects", "Xem danh sách dự án", "", "owner", "metadata"),
    ("bosses", "Xem các phiên BOSS", "", "owner", "metadata"),
    ("status", "Xem trạng thái phòng Dev", "", "owner", "metadata"),
    ("scheduler", "Bật, tắt hoặc xem chế độ điều phối", "<status|on|off> [tên dự án]", "owner", "scheduler"),
    ("workers", "Xem công việc của Worker", "", "owner", "metadata"),
    ("api", "Xem slot API và cooldown", "", "owner", "metadata"),
    ("resources", "Xem tài nguyên, task đang chạy và khóa", "", "owner", "metadata"),
    ("pending", "Xem câu hỏi đang chờ trả lời", "", "owner", "metadata"),
    ("select", "Chọn dự án để trao đổi", "<tên dự án>", "owner", "select"),
    ("files", "Khai báo hoặc xem tiến độ gom tệp", "[danh sách tên tệp]", "owner", "files"),
    ("files_cancel", "Hủy phiên chờ tệp của thông báo đang Reply", "", "owner", "files_cancel"),
    ("report", "Lấy báo cáo của dự án", "[tên dự án]", "owner", "report"),
    ("pause", "Yêu cầu tạm dừng dự án an toàn", "[tên dự án]", "owner", "pause"),
    ("resume", "Yêu cầu tiếp tục dự án", "[tên dự án]", "owner", "resume"),
    ("interval", "Chỉnh chu kỳ thông báo tiến độ", "<phút>", "owner", "interval"),
)
ROUTES = {f"/{name}": (authorization, handler) for name, _, _, authorization, handler in COMMANDS}
HELP = ("💬 <b>Điều hành dự án</b>\n\n"
        "Reply thông báo để gửi yêu cầu hoặc trả lời câu hỏi.\n"
        "Dùng /projects để xem tên dự án, rồi dùng /select để chọn.\n\n"
        + "\n".join(f"/{name}{' ' + escape(hint) if hint else ''} · {description}"
                    for name, description, hint, _, _ in COMMANDS))


def register_menu(api, gateway, *, verify=False, stop=None):
    owner = gateway.get("owner")
    if not owner:
        return {"status": "UNPAIRED"}
    catalog = [{"command": name, "description": description} for name, description, *_ in COMMANDS]
    languages = ["", "vi"]
    language = owner.get("language")
    if isinstance(language, str) and len(language) == 2 and language.isascii() and language.isalpha():
        if language not in languages:
            languages.append(language)
    digest = hashlib.sha256(json.dumps([catalog, languages], ensure_ascii=False).encode()).hexdigest()
    marker = {"epoch": owner["epoch"], "digest": digest}
    if not verify and gateway.get("menu_sync") == marker:
        return {"status": "CURRENT"}
    for language in languages:
        if stop is not None and stop.is_set():
            return {"status": "STOPPING"}
        context = {"scope": {"type": "chat", "chat_id": owner["chat"]}, "language_code": language}
        current = api.call("getMyCommands", context)
        if current != catalog:
            if stop is not None and stop.is_set():
                return {"status": "STOPPING"}
            if verify:
                return {"status": "MISMATCH", "language": language or "default"}
            if api.call("setMyCommands", dict(context, commands=catalog)) is not True:
                raise TelegramError("Telegram command registration unconfirmed")
            if stop is not None and stop.is_set():
                return {"status": "STOPPING"}
            if api.call("getMyCommands", context) != catalog:
                raise TelegramError("Telegram command list did not match")
    if not verify:
        with gateway.db:
            gateway.set("menu_sync", marker)
    return {"status": "VERIFIED", "languages": [code or "default" for code in languages],
            "commands": catalog}
