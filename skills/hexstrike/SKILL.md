---
name: hexstrike
description: Use the HexStrike AI MCP server (150+ offensive security tools: nmap, masscan, sqlmap, nuclei, hydra, metasploit…). Load this skill when a task needs a heavy attack toolchain that is missing locally, or when the operator has enabled the hexstrike-ai MCP server. Skills-first: prefer it before hand-writing tool wrappers.
---

# HexStrike AI（150+ 攻击工具 MCP 网关）

[HexStrike AI](https://github.com/0x4m4/hexstrike-ai) 是一个 MCP 服务器，
把 150+ 安全工具（nmap / masscan / rustscan / nuclei / sqlmap / ffuf /
nikto / hydra / hashcat / netexec / metasploit 常用模块 / CTF 工具…）
封装成可由 AI 直接调用的接口，并提供目标分析、参数优化、攻击链推荐等
智能辅助端点。

## 何时使用

- 任务需要本地没有安装的重型工具链（nuclei 模板库、metasploit、二进制分析套件…）；
- operator 已在 **系统 → MCP** 里启用 `hexstrike-ai`（模板一键填表，
  stdio：`python3 /path/to/hexstrike-ai/hexstrike_mcp.py --server http://localhost:8888`）；
- 需要批量并发跑多个扫描器并合并结果时（HexStrike 有内置进程管理与缓存）。

## 前提

1. 服务端已启动：`python3 hexstrike_server.py`（默认 127.0.0.1:8888，
   `--port` 可改；`/health` 可验证存活）。
2. 依赖的攻击工具已在**同一台机器**上安装（见仓库 README 的工具清单）。

## 使用约定

- 先调 HexStrike 的分析/推荐端点（如 `api_intelligence_analyze_target`），
  再选具体工具，避免盲目全量扫描。
- 遵守 RoE：目标必须在任务范围内。HexStrike 工具在服务端进程内执行，
  发起前请先确认目标合法性。
- 与本地工具冲突时优先本地（结果更可控、便于证据留痕）；HexStrike 用于
  补充缺失能力。
