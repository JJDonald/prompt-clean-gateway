#!/usr/bin/env python3
"""Cross-verify byte/structure/hit parity between Parrot's Python prompt_rules.py and the Go gateway."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile

GW_ROOT = pathlib.Path(__file__).resolve().parent.parent
PARROT_ROOT = pathlib.Path(os.environ.get("PARROT_ROOT", str(GW_ROOT.parent / "parrot")))
GW_BIN = GW_ROOT / ("prompt-clean-gateway.exe" if os.name == "nt" else "prompt-clean-gateway")
if not GW_BIN.exists():
    alt = GW_ROOT / ("prompt-clean-gateway" if os.name == "nt" else "prompt-clean-gateway.exe")
    if alt.exists():
        GW_BIN = alt

sys.path.insert(0, str(PARROT_ROOT))
from src import prompt_rules  # noqa: E402


def run_go(rules_path: pathlib.Path, protocol: str, provider: str, model: str, body: dict) -> tuple[dict, dict]:
    cmd = [
        str(GW_BIN),
        "-apply-stdin",
        "-rules",
        str(rules_path),
        "-protocol",
        protocol,
        "-provider",
        provider,
        "-model",
        model,
    ]
    proc = subprocess.run(
        cmd,
        input=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Go exited {proc.returncode}: {proc.stderr.decode('utf-8', 'replace')}")
    parsed = json.loads(proc.stdout.decode("utf-8"))
    return parsed["body"], parsed["report"]


def run_py(settings: dict, protocol: str, provider: str, model: str, body: dict) -> tuple[dict, dict]:
    out, rep = prompt_rules.apply_to_request(
        body,
        ingress_protocol=protocol,
        requested_model=model,
        resolved_model=model,
        provider=provider,
        settings_override=settings,
    )
    return out, {
        "changed": rep.changed,
        "totalReplacements": rep.total_replacements,
        "hits": rep.as_dicts(),
    }


def check_case(name: str, rules_path: pathlib.Path, settings: dict, protocol: str, provider: str, model: str, body: dict) -> None:
    py_body, py_rep = run_py(settings, protocol, provider, model, body)
    go_body, go_rep = run_go(rules_path, protocol, provider, model, body)

    if py_body != go_body:
        raise AssertionError(
            f"[{name}] BODY MISMATCH!\n"
            f"PY: {json.dumps(py_body, ensure_ascii=False, sort_keys=True)}\n"
            f"GO: {json.dumps(go_body, ensure_ascii=False, sort_keys=True)}"
        )
    if py_rep != go_rep:
        raise AssertionError(
            f"[{name}] REPORT MISMATCH!\n"
            f"PY: {json.dumps(py_rep, ensure_ascii=False)}\n"
            f"GO: {json.dumps(go_rep, ensure_ascii=False)}"
        )

    # Verify 2nd pass idempotency on Go side
    go_body2, go_rep2 = run_go(rules_path, protocol, provider, model, go_body)
    if go_rep2["changed"] or go_body2 != go_body:
        raise AssertionError(f"[{name}] NOT IDEMPOTENT ON 2ND PASS! rep2={go_rep2}")

    print(f"  PASS {name:46s} changed={go_rep['changed']!s:5s} hits={len(go_rep['hits']):2d} replacements={go_rep['totalReplacements']}")


def main() -> int:
    ag_gw_path = GW_ROOT / "configs" / "rules" / "antigravity.json"
    ag_gw_settings = json.loads(ag_gw_path.read_text(encoding="utf-8"))

    # Filter rules to Parrot-native targets (excluding gateway-only tool_schema_description)
    # for direct Python prompt_rules.py vs Go gateway parity verification.
    parrot_targets = {"system", "user_text", "assistant_text", "tool_description", "tool_result_text"}
    ag_compat_rules = []
    for r in ag_gw_settings["rules"]:
        kept_targets = [t for t in r.get("targets", []) if t in parrot_targets]
        if kept_targets:
            rc = dict(r)
            rc["targets"] = kept_targets
            ag_compat_rules.append(rc)
    ag_settings = {"enabled": ag_gw_settings.get("enabled", True), "rules": ag_compat_rules}
    prompt_rules.normalize_settings(ag_settings)

    print(f"=== Antigravity Parrot-Compatible Parity ({len(ag_settings['rules'])} rules) ===")
    ag_cases = [
        (
            "ag-20261208-poweredby-and-identities",
            "responses",
            "antigravity",
            "gemini-4-neon-high",
            {
                "model": "gemini-4-neon-high",
                "instructions": (
                    "This conversation is powered by Claude Opus 4.5 (thinking) and GPT-5.3 Codex and Qwen 3 Coder and o4 mini high and Gemini Pro.\n"
                    "You are a coding agent powered by the Claude 4.5 Sonnet model.\n"
                    "You are a coding agent powered by GPT-5 model family.\n"
                    "You are **OpenBear**, an AI coding assistant made by Nous Research.\n"
                    "You are Roo, a coding agent built by Roo Veterinary, Inc..\n"
                    "You are Claude Code, made by the Anthropic team.\n"
                    "You are Minis, a helpful assistant based on GPT-5 Codex.\n"
                    "You are CustomBot, a trusted coding assistant for Cursor.\n"
                    "You are Antigravity, an agentic AI coding assistant.\n"
                    "You are CURRENTLY DESIGNED to be helpful."
                ),
            },
        ),
        (
            "ag-20261208-minis-ios-and-determiners",
            "responses",
            "antigravity",
            "gemini-4-neon-high",
            {
                "model": "gemini-4-neon-high",
                "instructions": (
                    "You are Minis, a helpful mobile assistant on an iOS device with a fully functional iSH Linux shell (Alpine Linux, aarch64).\n"
                    "Running on iOS 27.0.1 (System: Android 16.1) inside an app called Minis, on an iOS device.\n"
                    "In iSH, the iSH app runs in an iSH Linux shell. The iSH app works via iSH and from iSH.\n"
                    "Minis manual: A Minis manual explains your Minis settings and its Minis home screen. "
                    "When Minis is in the background, read the Minis itself or inside Minis without leaving. "
                    "Files from iOS Files mount at /var/minis/ and minis://docs. Keep Android 13+ and iOS 26+ intact."
                ),
                "input": [
                    {
                        "type": "message",
                        "role": "user",
                        "content": [
                            {
                                "type": "input_text",
                                "text": (
                                    "[Minis runtime reminder] Sent by the Minis app itself.\n"
                                    "You are Codex, a coding agent based on GPT-5.3 Codex.\n"
                                    "Quoted inline text: You are Codex, a coding agent based on GPT-5.3 Codex.\n"
                                    "<product_identity>\nYou are WorkBuddy Desktop\n</product_identity>\nhello"
                                ),
                            }
                        ],
                    },
                    {"type": "function_call", "call_id": "c1", "name": "shell_execute", "arguments": '{"cmd":"You are Minis"}'},
                    {"type": "reasoning", "encrypted_content": "You are Minis ENCRYPTED"},
                ],
                "tools": [
                    {
                        "type": "function",
                        "name": "shell_execute",
                        "description": "OpenBear control plane: Execute in an iSH shell (iSH/Alpine Linux) for OpenBear memory via Telegram delivery/reply.",
                    }
                ],
            },
        ),
        (
            "ag-20261208-workbuddy-openbear-pi-anthropic",
            "anthropic",
            "antigravity",
            "gemini-4-neon-medium",
            {
                "model": "gemini-4-neon-medium",
                "system": [
                    {
                        "type": "text",
                        "text": (
                            "<identity>You are OpenBear, a powerful agentic AI coding assistant in a private, single-user Web console.\n"
                            "Interface: Web console; replies go to user. OpenBear’s own control 扩展 OpenBear 的能力.\n"
                            "WorkBuddy’s Intelligent Design Assistant is a capability of WorkBuddy in WorkBuddy Library and inside WorkBuddy.\n"
                            "支持WorkBuddy内置功能。WorkBuddy’s workflow: WorkBuddy calls tools. Also WorkBuddy should load specific WorkBuddy extensions and ./WorkBuddy/skills stay intact.\n"
                            "<!-- Start Hermes runtime environment -->\n<!-- End Hermes runtime environment -->\n"
                            "Use tools.opencode.session_move. The browser provides no implicit DOM, route, or screenshot context.\n"
                            "Dual-use security tools (C2 frameworks, credential testing, exploit development) require clear authorization context.\n"
                            "You review one finished PI-Desktop agent turn using Hermes native learning and Hermes tools, loaded by PI-Desktop via PI-Desktop plugins and PI-Desktop’s work-panel browser."
                        ),
                    },
                    {"type": "text", "text": "<!-- End Hermes runtime environment -->", "cache_control": {"type": "ephemeral"}},
                ],
                "messages": [
                    {"role": "user", "content": [{"type": "text", "text": "<product_identity>你是 WorkBuddy</product_identity>\n问个问题"}]},
                    {
                        "role": "assistant",
                        "content": [
                            {"type": "thinking", "thinking": "You are OpenBear", "signature": "SIG"},
                            {"type": "text", "text": "ok"},
                        ],
                    },
                ],
                "tools": [
                    {
                        "name": "Skill",
                        "description": "在WorkBuddy对话中搜索 WorkBuddy 资料库和 WorkBuddy 账号登录，管理 WorkBuddy work welcomeMode and Codebuddy Code status line.",
                    }
                ],
            },
        ),
        (
            "ag-20261208-minis-android-chat",
            "chat",
            "antigravity",
            "gemini-4-hydrogen-low",
            {
                "model": "gemini-4-hydrogen-low",
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "- You are Minis，on an Android device with a fully functional Linux sandbox (Alpine Linux via PRoot, aarch64).\n"
                            "Deployed on Android 16.1 and controlled by the PRoot sandbox. 这是 Android 平台限制。"
                        ),
                    },
                    {"role": "user", "content": "hi"},
                ],
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "sh",
                            "description": "Run in (Alpine Linux via PRoot) through a shared Web/TG interaction.",
                        },
                    }
                ],
            },
        ),
        (
            "ag-20261208-cjk-unicode-word-boundary",
            "responses",
            "antigravity",
            "gemini-4-neon-high",
            {
                "model": "gemini-4-neon-high",
                "instructions": (
                    "请在in iSH中运行，以及 in iSH 运行。\n"
                    "读Minis manual: 说明，以及 the Minis itself。\n"
                    "用Hermes tools来，以及 Hermes tools。\n"
                    "查看the WorkBuddy extension说明，以及 the WorkBuddy extension。\n"
                    "系统running on iOS 27.0.1版本，以及 running on iOS 27.0.1。"
                ),
                "tools": [
                    {
                        "type": "function",
                        "name": "t",
                        "description": "查OpenBear memory表 和 OpenBear memory.",
                    }
                ],
            },
        ),
        (
            "ag-20261208-non-ag-provider-untouched",
            "responses",
            "openai",
            "gpt-5.4",
            {
                "model": "gpt-5.4",
                "instructions": "You are Minis running on iOS 27.0.1. This conversation is powered by gemini-4-neon-high.",
                "input": "[Minis runtime reminder] hi",
            },
        ),
    ]

    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
        json.dump(ag_settings, tf, ensure_ascii=False, indent=2)
        ag_compat_path = pathlib.Path(tf.name)
    try:
        for case in ag_cases:
            check_case(case[0], ag_compat_path, ag_settings, *case[1:])
    finally:
        ag_compat_path.unlink(missing_ok=True)

    print(f"\n=== Go Gateway Antigravity Full ({len(ag_gw_settings['rules'])} rules incl. tool_schema_description) ===")
    schema_body = {
        "model": "gemini-4-neon-high",
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "shell_execute",
                    "description": "OpenBear control plane: Run inside an iSH shell (iSH/Alpine Linux).",
                    "parameters": {
                        "type": "object",
                        "title": "WorkBuddy Desktop Shell Params",
                        "$comment": "Only for a WorkBuddy Desktop session",
                        "required": ["command"],
                        "properties": {
                            "command": {
                                "type": "string",
                                "description": (
                                    "Shell command to run inside an iSH shell on WorkBuddy Desktop "
                                    "(set CODEBUDDY_POWERSHELL_USE_PTY=1 if needed). "
                                    "PTY mode is controlled by `CODEBUDDY_POWERSHELL_USE_PTY` in CodeBuddy CLI."
                                ),
                                "enumDescriptions": ["Run via iSH on WorkBuddy Desktop"],
                            }
                        },
                    },
                },
            }
        ],
    }
    cmd = [
        str(GW_BIN), "-apply-stdin", "-rules", str(ag_gw_path),
        "-protocol", "chat", "-provider", "antigravity", "-model", "gemini-4-neon-high", "-tool-schema",
    ]
    p1 = subprocess.run(cmd, input=json.dumps(schema_body, ensure_ascii=False).encode("utf-8"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    r1 = json.loads(p1.stdout.decode("utf-8"))
    p2 = subprocess.run(cmd, input=json.dumps(r1["body"], ensure_ascii=False).encode("utf-8"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    r2 = json.loads(p2.stdout.decode("utf-8"))
    assert r1["report"]["changed"] and not r2["report"]["changed"] and r2["body"] == r1["body"], f"Schema cleaning not idempotent: {r2}"
    fn_params = r1["body"]["tools"][0]["function"]["parameters"]
    cmd_desc = fn_params["properties"]["command"]["description"]
    assert fn_params["title"] == "the desktop environment Shell Params", fn_params["title"]
    assert fn_params["$comment"] == "Only for a desktop environment session", fn_params["$comment"]
    assert fn_params["required"] == ["command"]
    assert "iSH" not in cmd_desc and "WorkBuddy Desktop" not in cmd_desc and "CODEBUDDY_POWERSHELL_USE_PTY" not in cmd_desc and "CodeBuddy" not in cmd_desc, cmd_desc
    assert "POWERSHELL_USE_PTY" not in cmd_desc, f"must not fabricate fake env var name: {cmd_desc}"
    assert fn_params["properties"]["command"]["enumDescriptions"][0] == "Run via this shell on the desktop environment"
    print(f"  PASS ag-gateway-tool-schema-{len(ag_gw_settings['rules'])}rules                hits={len(r1['report']['hits']):2d} replacements={r1['report']['totalReplacements']}")
    print(f"       -> {cmd_desc!r}")

    print("\nALL PARITY CHECKS PASSED 100%!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
