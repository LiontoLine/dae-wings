# ruff: noqa: RUF001
"""The single `daedalus` terminal entry; startup reminders never resume work."""

from __future__ import annotations

import json
import shlex
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from daedalus.config import load_settings
from daedalus.errors import DaedalusError
from daedalus.service.control import command, default_config

HELP = """/start       开启后端       /stop        保存断点并关闭后端
/restart     保存断点并重启 /status      查看服务状态
/reminders   查看启动提醒   /tasks       查看任务
/approvals   查看待审批动作 /review ID   查看任务断点状态
/recover ID  收口崩溃任务为暂停 /resume ID 继续已暂停任务
/open        打开网页       /detach      保留后端，退出终端
/quit 或 Ctrl+C             保存断点，关闭后端并退出"""


def _api(settings, path: str, body=None):
    from daedalus.service.access import owner_headers

    host = settings.service.host
    if host in {"0.0.0.0", "::"}:
        host = "127.0.0.1"
    if ":" in host:
        host = "[" + host + "]"
    request = urllib.request.Request(
        f"http://{host}:{settings.service.port}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", **owner_headers(settings)},
        method="POST" if body is not None else "GET",
    )
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        try:
            payload = json.loads(error.read(20000))
            detail = payload.get("detail", payload.get("error", {}))
            message = detail if isinstance(detail, str) else detail.get("message", "请求被拒绝")
        except (ValueError, AttributeError):
            message = "请求被拒绝"
        raise DaedalusError(f"HTTP {error.code}：{message}") from None
    except (OSError, ValueError):
        raise DaedalusError("无法连接后端；使用 /start 开启，或 /status 查看状态") from None


def _reminders(settings, output):
    report = _api(settings, "/api/service")
    previous = report.get("previous_session", {})
    if previous.get("note"):
        print("上次备注：" + str(previous["note"]), file=output)
    reminders = report.get("reminders", [])
    for item in reminders:
        if "mission_id" in item:
            title = f"《{item['title']}》" if item.get("title") else ""
            print(f"  {item['mission_id']}{title} · {item.get('status', 'PAUSED')} · 待人工确认", file=output)
        else:
            print(
                f"  {item['run_id']} · 待人工审查 · 已验证 {len(item.get('verified_nodes', []))} 个节点，待续 {len(item.get('frontier', []))} 个节点",
                file=output,
            )
    print("中断任务未自动执行。" if reminders else "没有待恢复的中断任务。", file=output)


def _require_managed_backend(settings):
    report = _api(settings, "/api/service")
    if not report.get("control", {}).get("managed"):
        raise DaedalusError("恢复操作需要新版托管后端；当前旧服务只可查看，不会发送继续任务请求")
    health = _api(settings, "/api/health")
    if Path(health.get("workspace", "")).resolve() != settings.workspace.root_path.resolve():
        raise DaedalusError("后端与终端的工作区不同，拒绝恢复任务")


def _inspect_mission(settings, mission_id: str, output) -> dict:
    encoded = urllib.parse.quote(mission_id, safe="")
    payload = _api(settings, f"/api/dots/missions/{encoded}")
    mission = payload.get("mission") or payload
    running_bg = bool(payload.get("running_in_background"))
    status_label = f"{mission.get('status', 'UNKNOWN')}（后台执行中）" if running_bg else str(mission.get("status", "UNKNOWN"))
    print(f"任务：{mission.get('mission_id', mission_id)} · {mission.get('title') or '未命名任务'}", file=output)
    print(f"当前状态：{status_label}", file=output)
    progress = payload.get("latest_progress") or {}
    if isinstance(progress, dict) and progress:
        completed = [str(item) for item in progress.get("completed_items") or [] if str(item).strip()]
        pending = [str(item) for item in progress.get("pending_items") or [] if str(item).strip()]
        blockers = [str(item) for item in progress.get("open_blockers") or [] if str(item).strip()]
        if completed:
            print("已完成：" + "；".join(completed[:3])[:240], file=output)
        if pending:
            print("待继续：" + "；".join(pending[:3])[:240], file=output)
        if blockers:
            print("当前阻塞：" + "；".join(blockers[:3])[:240], file=output)
    elif isinstance(payload.get("latest_delivery"), dict) and payload["latest_delivery"].get("grade_label"):
        deliv = payload["latest_delivery"]
        reasons = "；".join(str(r) for r in (deliv.get("reasons") or [])[:2] if str(r).strip())
        suffix = f"（{reasons}）" if reasons else ""
        print(f"最近交付核验：{deliv['grade_label']}{suffix}"[:240], file=output)
    elif isinstance(payload.get("sessions"), list) and payload["sessions"]:
        last_sess = payload["sessions"][-1]
        if isinstance(last_sess, dict):
            print(
                f"最近会话：{last_sess.get('session_id', '')} · {last_sess.get('status', 'UNKNOWN')} · 轮次 {last_sess.get('turn_count', 0)}",
                file=output,
            )
    linked_runs = payload.get("linked_coding_runs") or []
    if linked_runs:
        print("关联编码记录：" + ", ".join(str(r) for r in linked_runs[:5]), file=output)
    return payload


def _recover(settings, mission_id: str, read, output) -> None:
    _require_managed_backend(settings)
    payload = _inspect_mission(settings, mission_id, output)
    mission = payload.get("mission") or payload
    status = str(mission.get("status") or "").upper()
    if payload.get("running_in_background"):
        raise DaedalusError(f"任务 {mission_id} 当前正在后台正常运行，拒绝执行崩溃恢复")
    if status != "RUNNING":
        hint = f"请运行 /resume {mission_id} 继续执行" if status in {"PAUSED", "WAITING_EVENT"} else "无需执行崩溃恢复"
        raise DaedalusError(f"任务 {mission_id} 当前状态为 {status or 'UNKNOWN'}，并非异常中断的 RUNNING 会话；{hint}")
    actor = read("操作者（默认 owner）：").strip() or "owner"
    note = read("恢复备注：").strip() or "terminal_manual_recover"
    if read("已核对上述中断状态？输入 y 将其收口为暂停，否则取消：[y/N] ").strip().lower() != "y":
        print("未执行崩溃恢复，任务状态保持不变。", file=output)
        return
    encoded = urllib.parse.quote(mission_id, safe="")
    _api(settings, f"/api/dots/missions/{encoded}/recover", {"actor": actor, "reason": note})
    print(f"已将异常中断任务 {mission_id} 收口为 PAUSED；如需继续执行请运行 /resume {mission_id}。", file=output)


def _resume(settings, mission_id: str, read, output) -> None:
    _require_managed_backend(settings)
    payload = _inspect_mission(settings, mission_id, output)
    mission = payload.get("mission") or payload
    status = str(mission.get("status") or "").upper()
    if payload.get("running_in_background"):
        raise DaedalusError(f"任务 {mission_id} 当前正在后台执行，无需重复继续")
    if status == "RUNNING":
        raise DaedalusError(f"任务 {mission_id} 处于未收口的异常中断状态（RUNNING）；请先运行 /recover {mission_id}，核对后再 /resume")
    if status == "AWAITING_APPROVAL":
        raise DaedalusError(f"任务 {mission_id} 正在等待审批，请先使用 /approvals 或工作台处理待审批动作")
    if status not in {"PAUSED", "WAITING_EVENT"}:
        raise DaedalusError(f"任务 {mission_id} 当前状态为 {status or 'UNKNOWN'}，不可使用 /resume 继续")
    actor = read("操作者（默认 owner）：").strip() or "owner"
    note = read("继续备注：").strip() or "terminal_manual_resume"
    if read("已核对上述任务断点？输入 y 明确继续执行，否则保持暂停：[y/N] ").strip().lower() != "y":
        print("未执行继续，任务保持暂停。", file=output)
        return
    encoded = urllib.parse.quote(mission_id, safe="")
    _api(settings, f"/api/dots/missions/{encoded}/resume", {"actor": actor, "reason": note, "wait": False})
    print(f"已提交继续执行任务 {mission_id}；请使用 /open 打开工作台或 /review {mission_id} 查看最新进度。", file=output)


def run_console(*, config_path="", open_browser=False, restart=False, read=None, output=None) -> int:
    output = output or sys.stdout
    read = read or input
    config = Path(config_path).expanduser().resolve() if config_path else default_config()
    settings = load_settings(config)
    print("Daedalus · 工程交付控制台", file=output)
    print("工作区：" + str(settings.workspace.root_path), file=output)
    print("启动只显示提醒；中断任务需人工审查后明确继续。", file=output)
    try:
        result = command("restart" if restart else "start", config, open_browser=open_browser)
        print(result["message"], file=output)
        _reminders(settings, output)
    except DaedalusError as error:
        print("提示：" + error.message, file=output)
    print(HELP, file=output)
    while True:
        try:
            line = read("daedalus> ")
            words = shlex.split(line.strip().removeprefix("/"))
            if not words:
                continue
            action, *arguments = words
            if action in {"quit", "exit"}:
                result = command("stop", config)
                print(result["message"], file=output)
                return 0
            if action == "detach":
                print("已退出控制台，后端保持原状态。", file=output)
                return 0
            if action in {"start", "stop", "restart", "status", "open"}:
                result = command("start" if action == "open" else action, config, open_browser=action == "open")
                print(result.get("message", result["status"]), file=output)
                if action in {"start", "restart"} and result["status"] == "running":
                    _reminders(settings, output)
            elif action in {"help", "?"}:
                print(HELP, file=output)
            elif action == "reminders":
                _reminders(settings, output)
            elif action == "tasks":
                missions = _api(settings, "/api/dots/missions").get("missions", [])
                if not missions:
                    print("当前没有任务。", file=output)
                for mission in missions:
                    title = f" · {mission['title']}" if mission.get("title") else ""
                    print(f"  {mission['mission_id']} · {mission.get('status', '')}{title}", file=output)
            elif action == "approvals":
                approvals = _api(settings, "/api/dots/approvals?status=AWAITING_APPROVAL").get("approvals", [])
                if not approvals:
                    print("当前没有待审批动作。", file=output)
                for item in approvals:
                    print(f"  {item.get('outbox_id', '')} · {item.get('tool_name', '')} · {item.get('status', '')}", file=output)
            elif action == "review":
                if len(arguments) != 1:
                    raise DaedalusError("用法：/review 任务ID")
                payload = _inspect_mission(settings, arguments[0], output)
                mission = payload.get("mission") or payload
                status = str(mission.get("status") or "").upper()
                if status == "RUNNING" and not payload.get("running_in_background"):
                    next_hint = f"异常中断收口请运行 /recover {arguments[0]}"
                elif status in {"PAUSED", "WAITING_EVENT"}:
                    next_hint = f"明确继续请运行 /resume {arguments[0]}"
                else:
                    next_hint = "如需操作请使用 /open 打开工作台"
                print(f"审查仅查看状态，任务未执行。{next_hint}", file=output)
            elif action == "recover":
                if len(arguments) != 1:
                    raise DaedalusError("用法：/recover 任务ID")
                _recover(settings, arguments[0], read, output)
            elif action == "resume":
                if len(arguments) != 1:
                    raise DaedalusError("用法：/resume 任务ID")
                _resume(settings, arguments[0], read, output)
            else:
                print("输入 /help 查看可用操作。", file=output)
        except (EOFError, KeyboardInterrupt):
            print("\n正在保存断点并关闭后端…", file=output)
            try:
                print(command("stop", config)["message"], file=output)
                return 0
            except DaedalusError as error:
                print(error.message, file=output)
                return 1
        except (DaedalusError, ValueError) as error:
            print("提示：" + str(error), file=output)
