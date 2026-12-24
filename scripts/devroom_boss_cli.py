"""CLI binding between native BOSS tool calls and the shared controller."""
from __future__ import annotations

import contextlib
import json
import time
import os
from pathlib import Path
import stat
import sys

from devroom_boss import BossRegistry, EVENT_ID, NOTICE_TEXT_LIMIT, event_id, exact_event_owner, identifier, safe_text, stable_project_id, thread_identity
from devroom_events import EventError
from devroom_build_profile import add_profile_parser, build_profile

TASK_ACTIONS = {"status", "wait", "followup", "accept", "resume", "stop", "close"}
EVENT_ACTIONS = {"answer", "ack", "cancel"}
FILTERED = {"watch", "inbox", "queue", "drain", "recover-legacy"}
LAB_HANDOFF_ACTIONS = {"lab-offer", "lab-return", "lab-retire", "lab-cancel", "lab-status"}


def _print(value):
    print(json.dumps(value, ensure_ascii=False, indent=2))


def _public(record):
    fields = ("boss_id", "project_id", "thread_id", "session_id", "workspace", "status", "checkpoint", "generation", "handoff_task")
    return {k: record[k] for k in fields if k in record}


def _read_public_text(filename, record, *, suffixes):
    try:
        path = Path(filename).resolve(strict=True)
        roots = (Path(record["workspace"]), Path(record["checkpoint"]).parent)
        if (path.suffix.casefold() not in suffixes
                or not any(path.is_relative_to(root) for root in roots)
                or path.name.casefold() in {"key.txt", "telegram_token.txt"}):
            raise EventError("Choose a reviewed text file in this project")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise EventError("Choose a regular text file")
            limit = NOTICE_TEXT_LIMIT * 4
            data = handle.read(limit + 1)
            if len(data) > limit:
                raise EventError("Reviewed text file exceeds the publication limit")
    except OSError:
        raise EventError("Unable to read the reviewed text file") from None
    try:
        return safe_text(data.decode("utf-8"), NOTICE_TEXT_LIMIT, preserve=True)
    except UnicodeDecodeError:
        raise EventError("Reviewed text file must use UTF-8") from None


def _publication_details(args, record):
    return {
        "body": _read_public_text(args.body_file, record, suffixes={".md"}) if args.body_file else "",
        "reason": args.reason or "", "remaining": args.remaining or "",
    }


def add_parser(parser):
    boss = parser.add_parser("boss", help="Bind this Codex thread to one project")
    commands = boss.add_subparsers(dest="boss_command", required=True)
    commands.add_parser("identity")
    add_profile_parser(commands)
    claim = commands.add_parser("claim")
    claim.add_argument("source")
    claim.add_argument("--project-id")
    claim.add_argument("--handoff-task", help="Receive the exact task prepared by the previous BOSS")
    prepare = commands.add_parser("handoff-next", help="Prepare one exact task for a future native BOSS chat")
    prepare.add_argument("task")
    handoff = commands.add_parser("handoff")
    handoff.add_argument("new_thread")
    handoff.add_argument("--summary")
    recovery = commands.add_parser("recover")
    recovery.add_argument("project")
    recovery.add_argument("old_boss")
    recovery.add_argument("new_thread")
    ack = commands.add_parser("ack")
    ack.add_argument("event_id")
    fallback = commands.add_parser(
        "worker-fallback",
        help="Evaluate a reviewed provider failure and register its exact successor",
    )
    fallback.add_argument("request_file")
    commands.add_parser(
        "native-arm",
        help="Attest the current native BOSS process and defer the history cutoff",
    )
    native_receive = commands.add_parser(
        "native-receive",
        help="Reconcile the exact current native user item without acknowledging it",
    )
    native_receive.add_argument("event_id", nargs="?")
    question = commands.add_parser("question")
    question.add_argument("key")
    question.add_argument("text", nargs="?")
    question.add_argument("--text-file")
    question.add_argument("--option", action="append", default=[])
    question.add_argument("--recommendation")
    question.add_argument("--blocked", action="store_true")
    question.add_argument("--reason", required=True)
    close_question = commands.add_parser("question-close", help="Close a question resolved outside Telegram")
    close_question.add_argument("question_id")
    notice = commands.add_parser("notify")
    progress = commands.add_parser("progress", help="Report a measured public task sample")
    progress.add_argument("task_id")
    progress.add_argument("run_id")
    progress.add_argument("kind")
    progress.add_argument("--observe", help="Existing project-local Ninja log or public counter journal")
    for option in ("phase", "target", "file", "route", "action", "blocker"):
        progress.add_argument("--" + option)
    for option in ("started", "at", "completed", "total", "compilers"):
        progress.add_argument("--" + option, type=int, required=option == "started")
    notice.add_argument("category")
    notice.add_argument("key")
    notice.add_argument("summary", nargs="?")
    notice.add_argument("--report")
    notice.add_argument("--turn-id", help="Exact native turn for a public BOSS message")
    notice.add_argument("--item-id", help="Exact native public message item within the turn")
    notice.add_argument("--attachment", action="append", default=[], metavar="RELATIVE",
                        help="Attach an approved file from this project's reports directory; repeat in order")
    pause = commands.add_parser("state")
    pause.add_argument("state", choices=("ACTIVE", "PAUSED"))
    pause.add_argument("--summary")
    lab_offer = commands.add_parser(
        "lab-offer",
        help="Offer one exact legacy LAB reservation to one registered borrower task",
    )
    lab_offer.add_argument("environment")
    lab_offer.add_argument("legacy_reservation_id")
    lab_offer.add_argument("borrower_project")
    lab_offer.add_argument("borrower_task")
    lab_offer.add_argument(
        "--checkpoint-note",
        "--note",
        dest="checkpoint_note",
        required=True,
        help="Bounded lender checkpoint note proving owned operations ended",
    )
    lab_return = commands.add_parser(
        "lab-return",
        help="Return a LAB after exact borrower admission release and cleanup",
    )
    lab_return.add_argument("environment")
    lab_return.add_argument("--task", dest="borrower_task", required=True)
    lab_return.add_argument("--cleanup-evidence", required=True)
    lab_return.add_argument("--note")
    lab_retire = commands.add_parser(
        "lab-retire", help="Retire a legacy hold after terminal cleanup and exact LAB verification",
    )
    lab_retire.add_argument("environment")
    lab_retire.add_argument("--reservation", dest="legacy_reservation_id", required=True)
    lab_retire.add_argument("--cleanup-evidence", required=True)
    lab_cancel = commands.add_parser(
        "lab-cancel",
        help="Cancel an offered LAB before the borrower reservation exists",
    )
    lab_cancel.add_argument("environment")
    lab_cancel.add_argument("--note", required=True)
    lab_status = commands.add_parser(
        "lab-status",
        help="Read a LAB handoff visible to the current lender or borrower",
    )
    lab_status.add_argument("environment", nargs="?")
    for command in (question, notice, pause, handoff):
        command.add_argument("--remaining", "--next-action")
    for command in (notice, pause, handoff):
        command.add_argument("--reason")
        command.add_argument("--body-file")
    for command in (question, notice):
        command.add_argument("--task-id")


def _assert_handoff_safe(root, record):
    from devroom_native_wake import NativeWakeError, assert_native_handoff_safe

    try:
        assert_native_handoff_safe(root, record)
    except NativeWakeError as exc:
        raise EventError(str(exc)) from None


def _command(ctl, args, registry, thread):
    action = args.boss_command
    if action == "recover":
        if thread or not sys.stdin.isatty():
            raise EventError("Recovery requires the Owner's local Terminal")
        record = registry.snapshot().get(args.project)
        if not record or record["boss_id"] != args.old_boss:
            raise EventError("Recovery requires the exact current BOSS ID")
        _assert_handoff_safe(ctl.ROOT, record)
        _print(_public(registry.handoff(record, args.new_thread)))
        return 0
    if not thread:
        raise EventError("Use the native room BOSS session")
    if action == "identity":
        record = registry.binding(thread)
        _print(_public(record) if record else {"thread_id": thread, "status": "UNASSIGNED"})
        return 0
    if action == "claim":
        source = Path(args.source)
        handoff_task = getattr(args, "handoff_task", None)
        if handoff_task is not None:
            canonical = source.resolve(strict=True)
            current = registry.snapshot().get(args.project_id or stable_project_id(canonical))
            if current and current["workspace"] == str(canonical) and current["thread_id"] != thread:
                _assert_handoff_safe(ctl.ROOT, current)
        claimed = registry.claim(thread, source, args.project_id, handoff_task=handoff_task)
        _print(_public(claimed))
        return 0
    record = registry.binding(thread)
    if not record:
        raise EventError("Claim the Owner's project first")
    project = record["project_id"]
    if action == "build-profile":
        with registry.lock(f"project-{project}", exclusive=False, nonblocking=True):
            if registry.binding(thread) != record:
                raise EventError("Project ownership changed")
            _print(build_profile(ctl.ROOT, record, args))
        return 0
    if action == "worker-fallback":
        from devroom_worker_fallback_dispatch import FallbackDispatchError, dispatch_fallback

        path = Path(args.request_file).resolve()
        staging = ctl.ROOT / "runtime/staging" / project
        if not path.is_relative_to(staging) or path.suffix != ".json":
            raise EventError("Fallback request must be a JSON file in this project's staging")
        try:
            if path.stat().st_size > 128 * 1024:
                raise EventError("Fallback request exceeds its size limit")
            request = json.loads(path.read_text(encoding="utf-8"))
            result = dispatch_fallback(ctl, request, boss=record, registry=registry)
        except (OSError, ValueError, FallbackDispatchError) as exc:
            raise EventError(str(exc)) from None
        _print(result)
        return 0
    if action in LAB_HANDOFF_ACTIONS:
        from devroom_lab_handoff import LabHandoffError, handle_boss_command

        projects = [project]
        if action == "lab-offer":
            projects.append(args.borrower_project)
        try:
            with contextlib.ExitStack() as stack:
                for locked_project in sorted(set(projects)):
                    stack.enter_context(
                        registry.lock(
                            f"project-{locked_project}",
                            exclusive=True,
                            nonblocking=True,
                        )
                    )
                current = registry.binding(thread)
                if not current or current["generation"] != record["generation"]:
                    raise EventError("Project ownership changed")
                result = handle_boss_command(
                    ctl.ROOT,
                    current,
                    action=action,
                    environment_id=getattr(args, "environment", None),
                    legacy_reservation_id=getattr(
                        args, "legacy_reservation_id", None
                    ),
                    borrower_project=getattr(args, "borrower_project", None),
                    borrower_task=getattr(args, "borrower_task", None),
                    checkpoint_note=getattr(args, "checkpoint_note", None)
                    or getattr(args, "note", None),
                    cleanup_evidence=getattr(args, "cleanup_evidence", None),
                )
        except LabHandoffError as exc:
            raise EventError(str(exc)) from None
        _print(result)
        return 0
    if action == "handoff-next":
        _assert_handoff_safe(ctl.ROOT, record)
        _print(registry.prepare_handoff(record, args.task))
        return 0
    if action == "handoff":
        _assert_handoff_safe(ctl.ROOT, record)
        _print(_public(registry.handoff(record, args.new_thread, summary=args.summary or "",
                                        **_publication_details(args, record))))
        return 0
    if action in {"native-arm", "native-receive"}:
        from devroom_native_wake import NativeWakeError, arm_native, receive_native

        requested_event_id = getattr(args, "event_id", None)
        if requested_event_id and not EVENT_ID.fullmatch(requested_event_id):
            raise EventError("Invalid Owner event ID")
        operation = arm_native if action == "native-arm" else receive_native
        try:
            options = {"thread_id": thread}
            if action == "native-receive" and requested_event_id:
                options["event_id"] = requested_event_id
            _print(operation(ctl.ROOT, **options))
        except NativeWakeError as exc:
            raise EventError(str(exc)) from None
        return 0
    project_completion = action == "notify" and args.category == "PROJECT_COMPLETED"
    with registry.lock(f"project-{project}", exclusive=action in {"state", "question-close"} or project_completion,
                       nonblocking=True):
        current = registry.binding(thread)
        if not current or current["generation"] != record["generation"]:
            raise EventError("Project ownership changed")
        if action == "ack":
            if not EVENT_ID.fullmatch(args.event_id):
                raise EventError("Invalid Owner event ID")
            inbox = registry.inbox(project)
            event = inbox.get(args.event_id)
            if event["type"] == "FILES_READY" and not exact_event_owner(current, event):
                raise EventError("File collection belongs to a different BOSS session")
            if event["delivery"].get("thread_id") != thread:
                raise EventError("Owner event has no delivery receipt from this thread")
            receipt = inbox.acknowledge(args.event_id, "OWNER_REQUEST_ACCEPTED",
                                        details={"thread_id": thread, "boss_id": current["boss_id"]})
            _print({"event_id": args.event_id, "status": receipt["delivery"]["state"].upper()})
        elif action == "progress":
            from devroom_progress import card_sample

            sample = card_sample(dict(vars(args), run=args.run_id, at=args.at or int(time.time())))
            task = identifier(args.task_id)
            if args.observe:
                from devroom_progress import observed_path
                sample["observe"] = str(observed_path(ctl.ROOT, current, args.observe))
            event = registry.notice(
                current, "PROGRESS", "", task_id=task,
                key=event_id("progress", task, sample["run"], json.dumps(sample, sort_keys=True)),
                progress_sample=sample, body="Cập nhật tiến độ",
            )
            _print({"event_id": event["event_id"]})
        elif action == "question":
            if bool(args.text) == bool(args.text_file):
                raise EventError("Supply question text or --text-file")
            text = (_read_public_text(args.text_file, current, suffixes={".md", ".txt"})
                    if args.text_file else args.text)
            data = {"options": args.option, "recommendation": args.recommendation or "", "blocked": args.blocked}
            category = "NEEDS_INPUT" if args.blocked else "OWNER_QUESTION"
            event = registry.notice(current, category, text, key=args.key, question=data,
                                    reason=safe_text(args.reason, NOTICE_TEXT_LIMIT, preserve=True),
                                    remaining=args.remaining or "",
                                    task_id=args.task_id or current.get("handoff_task"))
            _print({"question_id": event["event_id"]})
        elif action == "question-close":
            registry.close_question(current, args.question_id)
            _print({"question_id": args.question_id, "status": "CLOSED"})
        elif action == "notify":
            if args.category in {"QUESTION", "OWNER_QUESTION"}:
                raise EventError("Use boss question to publish a question")
            if args.turn_id or args.item_id:
                if (not args.turn_id or not args.item_id or args.category not in {"BOSS_MESSAGE", "BOSS_FINAL"}
                        or args.attachment or args.report or args.reason or args.remaining
                        or bool(args.body_file) == bool(args.summary)):
                    raise EventError("Use both native IDs with one public text or body file")
                from devroom_native_wake import publish_visible_message

                turn = identifier(args.turn_id)
                item = identifier(args.item_id)
                body = _publication_details(args, record)["body"] or args.summary
                keys = publish_visible_message(
                    registry, current, phase="commentary" if args.category == "BOSS_MESSAGE" else "final_answer",
                    turn_id=turn, item_key=turn + ":" + item, text=body,
                )
                _print({"event_ids": keys})
                return 0
            if project_completion:
                tasks = ctl.AdmissionStore(ctl.ROOT).read_queue()["tasks"]
                if any(task["project_id"] == project and task["status"] != "accepted" for task in tasks):
                    raise EventError("Project still has tasks awaiting acceptance")
            if args.report:
                from devroom_telegram_report import ReportError, ReportTooLarge, report_document
                try:
                    report_document(ctl.ROOT, project, args.report)
                except ReportTooLarge:
                    pass
                except ReportError:
                    raise EventError("Report failed the Telegram allowlist or credential check") from None
            event = registry.notice(current, args.category, args.summary or "", key=args.key,
                                    task_id=args.task_id, report=args.report,
                                    attachments=args.attachment,
                                    **_publication_details(args, current))
            result = {"event_id": event["event_id"]}
            if "attachments" in event:
                result["attachments"] = event["attachments"]
            _print(result)
        elif action == "state":
            details = _publication_details(args, current)
            with registry.lock("registry"):
                projects = registry.snapshot()
                current = projects[project]
                changing = current["status"] != args.state or (
                    args.state == "ACTIVE" and registry.admission_paused(current)
                )
                if changing or args.summary or any(details.values()):
                    registry.checkpoint(project)
                    paused = args.state == "PAUSED"
                    category = "PAUSED" if paused else "RESUMED"
                    default = ("Điều phối dự án đã tạm dừng sau khi lưu checkpoint." if paused else
                               "BOSS tiếp tục điều phối dự án từ checkpoint.")
                    summary = args.summary or default
                    if changing:
                        sequence = current.get("state_sequence", 0) + 1
                        current = dict(current, status=args.state, state_sequence=sequence)
                        if not paused:
                            current["scheduler_resumed_at"] = time.time()
                        key = f"state-{sequence}"
                    else:
                        key = "state-info-" + event_id(str(current.get("state_sequence", 0)), summary, *details.values())
                    notice = registry.notice(current, category, summary, key=key, **details)
                    if changing:
                        projects[project] = current
                        ctl.atomic_write_json(registry.path, {"schema_version": 1, "projects": projects})
                    _print(dict(_public(current), event_id=notice["event_id"]))
                else:
                    _print(_public(current))
    return 0


def run(ctl, args):
    command = args.command
    if command in {"doctor", "policy", "v3-policy", "scheduler"}:
        return args.handler(args)
    thread = thread_identity(ctl.ROOT)
    if command == "boss" or thread or (ctl.ROOT / "runtime/boss/registry.json").is_file():
        registry = BossRegistry(ctl.ROOT)
    else:
        return args.handler(args)
    if command == "boss":
        return _command(ctl, args, registry, thread)
    snapshot = registry.snapshot()
    binding = next((v for v in snapshot.values() if v["thread_id"] == thread), None)
    if not snapshot and not binding:
        return args.handler(args)
    project = binding["project_id"] if binding else None
    # Keep the shared admission store authoritative, and expose only this
    # project's public rows to a bound session.
    queue = ctl.AdmissionStore(ctl.ROOT).read_queue()
    indexed = {row["task_id"]: row for row in queue["tasks"]}
    allowed = [task for task, row in indexed.items() if (
        row["project_id"] == project if binding else row["project_id"] not in snapshot
    )]

    def check(task_id):
        if not isinstance(task_id, str) or not ctl.TASK_ID_RE.fullmatch(task_id):
            raise EventError("Specify an exact task ID")
        if task_id in indexed and task_id not in allowed:
            raise EventError("Task is outside this BOSS scope")
        task = ctl.task_context(task_id)
        if task_id in indexed and task.project_id != indexed[task_id]["project_id"]:
            raise EventError("Task packet no longer matches its registered project")
        if binding and task.project_id != project:
            raise EventError("Task is outside this BOSS scope")
        return task

    with contextlib.ExitStack() as stack:
        def guard_legacy(targets):
            if binding:
                return
            for target in sorted(set(targets)):
                stack.enter_context(registry.lock(f"project-{identifier(target)}", exclusive=False))
            if set(targets) & registry.snapshot().keys():
                raise EventError("Project is already bound to a native BOSS thread")

        if binding:
            stack.enter_context(registry.lock(f"project-{project}", exclusive=False))
            binding = registry.binding(thread)
            if not binding or binding["project_id"] != project:
                raise EventError("Project ownership changed")
        if binding and binding["status"] == "PAUSED" and command in {"drain", "resume", "answer", "followup"}:
            raise EventError("Resume this project with boss state ACTIVE first")
        if command in {"dispatch", "dispatch-batch"}:
            files = [args.task_file] if command == "dispatch" else args.task_files
            tasks = [ctl.load_task(path) for path in files]
            batch = {item.task_id for item in tasks}
            guard_legacy([item.project_id for item in tasks])
            for task in tasks:
                target = task.project_id
                if (binding and target != project) or (not binding and target in registry.snapshot()):
                    raise EventError("Task packet is outside this BOSS scope")
                if binding:
                    if binding["status"] == "PAUSED":
                        raise EventError("Resume this project before dispatch")
                    if task.data.get("project_checkpoint") != binding["checkpoint"]:
                        raise EventError("Task checkpoint does not match BOSS ownership")
                    for dependency in task.dependencies:
                        if dependency not in batch and dependency not in allowed:
                            raise EventError("Dependency is not registered in this project")
                if task.task_id in indexed and indexed[task.task_id]["project_id"] != target:
                    raise EventError("Task ID belongs to a different project")
        elif command in TASK_ACTIONS:
            task = check(args.task_id)
            guard_legacy([task.project_id])
        elif command in EVENT_ACTIONS:
            if not EVENT_ID.fullmatch(args.event_id):
                raise EventError("Invalid Worker event ID")
            event = ctl._event_inbox().get(args.event_id)
            task = check(event["task_id"])
            guard_legacy([task.project_id])
        elif command in FILTERED:
            requested = [args.task_id] if command == "inbox" and args.task_id else getattr(args, "task_ids", None)
            if requested is not None:
                guard_legacy([check(task_id).project_id for task_id in requested])
            elif command != "queue":
                guard_legacy([indexed[task_id]["project_id"] for task_id in allowed])
            selected = requested if requested is not None else allowed
            if command == "watch":
                if binding:
                    stack.close()
                return ctl._cmd_watch(args.timeout, selected, registry=registry if binding else None, boss=binding)
            if command == "inbox":
                workers = ctl._reconcile_pending_events(ctl._event_inbox(), ctl.ROOT, selected)
                owner = []
                if binding:
                    from devroom_native_wake import inbox_owner_entries

                    for event in inbox_owner_entries(
                        ctl.ROOT, binding, registry.inbox(project).pending()
                    ):
                        summary = {key: event[key] for key in ("type", "event_id", "delivery")}
                        if "native" in event:
                            summary["native"] = event["native"]
                        if event["type"] == "FILES_READY":
                            if not exact_event_owner(binding, event):
                                raise EventError("File collection belongs to a different BOSS session")
                            summary.update(collection_id=event["collection_id"], file_count=len(event["files"]))
                        owner.append(summary)
                if args.json:
                    _print(workers + owner)
                else:
                    for event in workers:
                        print(ctl._format_event_line(event))
                    for event in owner:
                        suffix = f" files={event['file_count']}" if "file_count" in event else ""
                        native = event.get("native") or {}
                        if native.get("state"):
                            suffix += f" native={native['state']}"
                        print(f"{event['type']} {event['event_id']} {event['delivery']['state']}" + suffix)
                    if not workers and not owner:
                        print("INBOX EMPTY")
                return 0
            if command == "queue":
                rows = [row for row in queue["tasks"] if row["task_id"] in allowed]
                from devroom_scheduler import task_state

                values = []
                for row in rows:
                    state, reason = task_state(ctl.ROOT, row, binding)
                    values.append({"task_id": row["task_id"], "project_id": row["project_id"],
                                   "status": row["status"], "scheduler_state": state,
                                   **({"queue_reason": reason} if reason else {})})
                _print({"tasks": values})
                return 0
            if not selected:
                print("EMPTY")
                return 0
            args.task_ids = selected
        result = args.handler(args)
        if binding and command == "accept" and result == 0:
            registry.notice(binding, "ACCEPTANCE", "BOSS đã duyệt kết quả.",
                            key=f"{task.task_id[:47]}-a{task.attempt}", task_id=task.task_id)
        return result
