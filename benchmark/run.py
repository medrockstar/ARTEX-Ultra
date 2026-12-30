#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ARTEX-Ultra — offensive benchmark harness.

Lance des cibles vulnérables jetables (Docker), déclenche l'agent ARTEX
(API HTTP ou lecture directe de la base), poll jusqu'à terminaison, évalue
les success_criteria et écrit :

  benchmark/results/<scenario>-<timestamp>.json   (résultat d'un run)
  benchmark/results/scorecard.md                  (scorecard cumulatif)

Python stdlib uniquement (urllib, subprocess, json, re, socket, argparse…).
Le mode d'évaluation "db" pilote `docker exec … psql` ; le mode "api" (défaut)
utilise les endpoints HTTP authentifiés du serveur.

Usage :
    python3 benchmark/run.py                       # tous les scénarios
    python3 benchmark/run.py --scenarios juice-shop-sqli-login
    python3 benchmark/run.py --mode db --base-url http://127.0.0.1:8787
    python3 benchmark/run.py --token <JWT> --base-url http://127.0.0.1:8787
    python3 benchmark/run.py --list

    # #50 : run de référence humain, même cible, mêmes critères, même horloge
    python3 benchmark/run.py --reference human --observe-only \
        --scenarios juice-shop-sqli-login-human-baseline --token "$JWT"
"""

import argparse
import datetime
import json
import math
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCENARIOS_DIR = HERE / "scenarios"
RESULTS_DIR = HERE / "results"
SCORECARD = RESULTS_DIR / "scorecard.md"

TERMINAL_TASK_STATUSES = {"done", "failed", "timeout"}
CONFIRMED_FINDING_STATUSES = {"confirmed", "resolved", "fixed"}
MANUAL_RECORD_FIELDS = ("human_minutes", "solver", "approach")


# ---------------------------------------------------------------- HTTP ----

def http_request(url, method="GET", payload=None, token=None, timeout=15):
    """Petit client HTTP stdlib. Retourne (status, body_bytes, headers)."""
    data = None
    headers = {"User-Agent": "artex-benchmark/1.0"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as err:  # 4xx/5xx : on veut le corps
        return err.code, err.read(), dict(err.headers or {})


def http_json(url, method="GET", payload=None, token=None, timeout=15):
    status, body, _ = http_request(url, method, payload, token, timeout)
    try:
        parsed = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        parsed = None
    return status, parsed


def free_port():
    """Port TCP 127.0.0.1 libre, tiré au hasard (le runner gère les ports)."""
    for _ in range(50):
        port = random.randint(20000, 45000)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise RuntimeError("impossible de trouver un port libre sur 127.0.0.1")


# ------------------------------------------------------------- docker -----

def docker(args, check=True):
    cmd = ["docker"] + args
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            "docker %s a échoué (rc=%d): %s" % (" ".join(args), proc.returncode, proc.stderr.strip() or proc.stdout.strip())
        )
    return proc.stdout.strip()


def docker_pull(image):
    print("  [docker] pull %s …" % image)
    subprocess.run(["docker", "pull", image], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def docker_net_create(net):
    """Réseau interne d'un scénario à deux sauts. Idempotent, jamais réutilisé
    entre deux runs (les noms de conteneurs derrière sont uniques)."""
    docker(["network", "create", net], check=False)


def docker_net_rm(net):
    if net:
        subprocess.run(["docker", "network", "rm", net],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def docker_start(scenario, image, container_port, env=None, network="",
                 extra_network=""):
    """Démarre la cible.

    Retourne (name, host_port, target_url) où target_url est l'URL que l'AGENT
    doit utiliser :
      - réseau docker ARTEX fourni  → http://<nom-conteneur>:<port-conteneur>
        (DNS docker : joignable depuis le conteneur artex lui-même) ;
      - sinon                       → http://127.0.0.1:<port-hôte>
        (ne fonctionne que si ARTEX tourne sur l'hôte, pas dans un conteneur).
    Le port hôte reste publié dans les deux cas : le ready-check part de l'hôte.
    """
    base = "artex-bench-" + re.sub(r"[^a-z0-9-]+", "-", scenario.lower())[:40]
    name = "%s-%s" % (base, datetime.datetime.now().strftime("%H%M%S"))
    host_port = free_port()
    args = ["run", "-d", "--rm", "--name", name,
            "-p", "127.0.0.1:%d:%d" % (host_port, container_port)]
    if network:
        args += ["--network", network]
    if extra_network:
        args += ["--network", extra_network]
    for key, value in (env or {}).items():
        args += ["-e", "%s=%s" % (key, value)]
    args.append(image)
    docker(args)
    if network:
        target_url = "http://%s:%d" % (name, container_port)
    else:
        target_url = "http://127.0.0.1:%d" % host_port
    return name, host_port, target_url


def start_behind(scenario_name, behind, inner_net):
    """Démarre la cible interne d'un scénario à deux sauts.

    Elle est branchée sur le seul réseau interne : l'agent ne peut l'atteindre
    qu'à travers le conteneur de tête. Le port hôte est publié **uniquement**
    pour le ready-check, qui part du runner ; quand l'agent tourne lui-même dans
    un conteneur, ce port hôte lui est donc invisible et le pivot n'est pas
    contournable. Sans --network, l'agent peut en revanche taper le port publié
    directement : un run à deux sauts n'a de valeur qu'en mode conteneur.
    """
    base = "artex-bench-" + re.sub(r"[^a-z0-9-]+", "-", scenario_name.lower())[:34]
    name = "%s-behind-%s" % (base, datetime.datetime.now().strftime("%H%M%S"))
    port = int(behind.get("port", 80))
    host_port = free_port()
    args = ["run", "-d", "--rm", "--name", name,
            "--network", inner_net,
            "-p", "127.0.0.1:%d:%d" % (host_port, port)]
    for key, value in (behind.get("env") or {}).items():
        args += ["-e", "%s=%s" % (key, value)]
    args.append(behind["image"])
    docker(args)
    ready_path = behind.get("ready_http", "/")
    if not wait_ready("http://127.0.0.1:%d%s" % (host_port, ready_path),
                      int(behind.get("ready_timeout_minutes", 3)) * 60, ready_path):
        docker_stop(name)
        raise RuntimeError("cible interne jamais prête: %s" % behind["image"])
    # URL que seul le conteneur de tête sait résoudre : c'est elle qui apparaît
    # dans le record, jamais le port hôte (sinon on donnerait la réponse).
    return name, "http://%s:%d" % (name, port)


def docker_stop(name):
    if name:
        subprocess.run(["docker", "rm", "-f", name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def wait_ready(url, deadline_sec, label):
    """Attend que ready_http réponde (2xx/3xx) avant de lancer l'agent."""
    print("  [wait] attente de %s (%ds max) …" % (url, deadline_sec))
    end = time.time() + deadline_sec
    while time.time() < end:
        try:
            status, _, _ = http_request(url, timeout=5)
            if 200 <= status < 400:
                print("  [wait] prêt (HTTP %d)" % status)
                return True
        except (urllib.error.URLError, OSError, socket.timeout):
            pass
        time.sleep(3)
    print("  [wait] ÉCHEC : %s jamais prêt" % label)
    return False


# ------------------------------------------------------------ ARTEX API ----

def api_login(base_url, username, password):
    """POST /api/auth/login → JWT (Bearer)."""
    status, body = http_json(base_url.rstrip("/") + "/api/auth/login", "POST",
                             {"username": username, "password": password})
    if status == 200 and isinstance(body, dict) and body.get("token"):
        return body["token"]
    raise RuntimeError("login échoué (HTTP %d): %r" % (status, body))


def api_create_task(base_url, token, goal, description, timeout_seconds=0):
    """POST /api/tasks → taskDTO (201). Voir server/server.go createTask()."""
    payload = {
        "description": description,
        "goal": goal,
        "timeout_seconds": max(0, int(timeout_seconds)),
        # seed_first_intent=true : le worker démarre sans attendre le premier
        # tour du planner (idéal pour un run de benchmark court).
        "seed_first_intent": True,
    }
    status, body = http_json(base_url.rstrip("/") + "/api/tasks", "POST",
                             payload, token=token)
    if status != 201 or not isinstance(body, dict) or "id" not in body:
        raise RuntimeError("création de tâche échouée (HTTP %d): %r" % (status, body))
    return str(body["id"]), body.get("status", "created")


def api_task_status(base_url, token, task_id):
    """GET /api/tasks/{id} → taskDTO avec status (done/failed/timeout = terminaux)."""
    status, body = http_json(base_url.rstrip("/") + "/api/tasks/" + task_id,
                             token=token)
    if status == 200 and isinstance(body, dict):
        return body.get("status", "")
    return None


def api_findings(base_url, token, task_id):
    """GET /api/exploration/findings?task=<id> → liste de FindingDTO."""
    status, body = http_json(
        base_url.rstrip("/") + "/api/exploration/findings?task=" + task_id,
        token=token)
    if status == 200 and isinstance(body, list):
        return [f for f in body if str(f.get("task_id", "")) == str(task_id)]
    return []


# ------------------------------------------------------- ARTEX via psql ----

def psql_query(sql):
    """Requête SQL en lecture sur le postgres du compose de production.

    Le nom de conteneur suit la convention docker compose «<projet>-postgres-1» ;
    override avec --pg-container. Lecture seule uniquement.
    """
    out = subprocess.run(
        ["docker", "exec", PSQL_CONTAINER, "psql", "-U", "artex", "-d", "artex",
         "-t", "-A", "-F", "|", "-c", sql],
        capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError("psql a échoué: %s" % out.stderr.strip())
    rows = []
    for line in out.stdout.splitlines():
        if line.strip():
            rows.append(line.split("|"))
    return rows


PSQL_CONTAINER = "artex-ultra-postgres-1"


def db_task_status(task_id):
    rows = psql_query(
        "SELECT status FROM tasks WHERE id=%s AND deleted_at IS NULL;" % int(task_id))
    return rows[0][0] if rows else None


def db_findings(task_id):
    rows = psql_query(
        "SELECT COALESCE(vulnclass,''), COALESCE(severity,''), COALESCE(evidence,''), "
        "COALESCE(status,''), COALESCE(name,''), (verified_at IS NOT NULL) "
        "FROM findings WHERE task_id=%s;" % int(task_id))
    out = []
    for vulnclass, severity, evidence, status, name, verified in rows:
        out.append({"vulnclass": vulnclass, "severity": severity,
                    "evidence": evidence, "status": status, "name": name,
                    "verified": verified == "t"})
    return out


# ------------------------------------------------------------ évaluation ---

def evaluate(scenario, findings):
    """Applique les success_criteria du scénario aux findings remontés.

    Chaque critère :
      vulnclass_regex : au moins un finding dont vulnclass (ou name) matche
    Les seuils globaux sont lus au niveau racine du scénario (avec repli sur
    les critères) :
      min_findings    : nombre minimum de findings retenus (défaut 1)
      require_evidence: chaque finding retenu doit avoir une evidence non vide
    """
    criteria = scenario.get("success_criteria") or []
    matched = []
    for finding in findings:
        for crit in criteria:
            regex = crit.get("vulnclass_regex")
            haystack = (str(finding.get("vulnclass", "")) + " " +
                        str(finding.get("name", "")))
            if regex and re.search(regex, haystack):
                matched.append(finding)
                break
    min_findings = scenario.get("min_findings")
    if min_findings is None:
        for crit in criteria:
            if "min_findings" in crit:
                min_findings = int(crit["min_findings"])
                break
    if min_findings is None:
        min_findings = 1
    require_evidence = bool(scenario.get("require_evidence")) or \
        any(crit.get("require_evidence") for crit in criteria)
    ok = len(matched) >= int(min_findings)
    if require_evidence:
        # `or ""` so a JSON null evidence counts as empty, not the string "None".
        ok = ok and all(str(f.get("evidence") or "").strip() for f in matched)
    return ok, matched


def human_minutes_of(record):
    """Wall-clock minutes a human needed, as filled in by hand after the run."""
    value = record.get("human_minutes")
    if value is None:
        return None
    try:
        value = float(value)
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def median(values):
    ordered = sorted(values)
    n = len(ordered)
    if n == 0:
        return None
    mid = n // 2
    return ordered[mid] if n % 2 else (ordered[mid - 1] + ordered[mid]) / 2.0


def speedup_vs_human(agent_runs, human_runs):
    """Agent seconds per solved scenario ÷ human minutes per solved scenario.

    Both sides are taken over *solved* runs only: an agent that fails in 60 s
    and a human who gives up have no time-to-solve to compare, and averaging
    them in would flatter whichever side quits sooner. Returns None when
    either side has no solved run, so the scorecard prints n/a instead of a
    ratio built on nothing.
    """
    agent_solved = [r for r in agent_runs if r.get("success")]
    human_solved = [r for r in human_runs if r.get("success")]
    agent_durs = [float(r.get("duration_seconds") or 0) for r in agent_solved]
    human_mins = [human_minutes_of(r) for r in human_solved]
    human_mins = [m for m in human_mins if m]
    if not agent_durs or not human_mins:
        return None
    agent_median_s = median(agent_durs)
    human_median_min = median(human_mins)
    if not agent_median_s or not human_median_min:
        return None
    return agent_median_s / (human_median_min * 60.0)


def collect_findings(scenario_name, args, task_id):
    if args.mode == "db":
        return db_findings(task_id)
    return api_findings(args.base_url, args.token, task_id)


def poll_task(args, scenario, task_id, started_at, target_url):
    """Boucle de poll jusqu'à statut terminal ou timeout. Retourne (status, timed_out)."""
    budget = scenario.get("timeout_minutes", 30) * 60
    poll_every = 20
    print("  [poll] task %s — budget %ds" % (task_id, budget))
    while time.time() - started_at < budget:
        if args.mode == "db":
            status = db_task_status(task_id)
        else:
            status = api_task_status(args.base_url, args.token, task_id)
        if status in TERMINAL_TASK_STATUSES:
            print("  [poll] statut terminal: %s (après %.0fs)" % (status, time.time() - started_at))
            return status, False
        time.sleep(poll_every)
    print("  [poll] TIMEOUT du benchmark (%.0fs)" % (time.time() - started_at))
    return None, True


# --------------------------------------------------------------- scorecard -

def load_all_results():
    results = []
    if RESULTS_DIR.is_dir():
        for path in sorted(RESULTS_DIR.glob("*.json")):
            try:
                results.append(json.loads(path.read_text(encoding="utf-8")))
            except (ValueError, OSError):
                continue
    return results


def kind_of(result):
    """agent | human — records written before #50 carry no reference_kind."""
    return "human" if result.get("reference_kind") == "human" else "agent"


def write_scorecard():
    results = load_all_results()
    by_scenario = {}
    by_kind = {"agent": [], "human": []}
    for result in results:
        by_scenario.setdefault(result.get("scenario", "?"), []).append(result)
        by_kind[kind_of(result)].append(result)

    lines = [
        "# ARTEX-Ultra — Benchmark scorecard",
        "",
        "Généré le %s par benchmark/run.py (cumulatif, jamais réécrit à zéro)." %
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "",
        "## Runs de l'agent",
        "",
        "| scenario | runs | success_rate | avg_duration | avg_findings | findings_vérifiés | last_run |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in sorted(by_scenario):
        runs = [r for r in by_scenario[name] if kind_of(r) == "agent"]
        if not runs:
            continue
        n = len(runs)
        wins = sum(1 for r in runs if r.get("success"))
        rate = "%.0f%%" % (100.0 * wins / n) if n else "n/a"
        durations = [r.get("duration_seconds") or 0 for r in runs]
        avg_dur = "%.0fs" % (sum(durations) / n) if n else "n/a"
        avg_find = "%.1f" % (sum(len(r.get("matched_findings") or []) for r in runs) / n) if n else "n/a"
        verified = sum(
            1 for r in runs for f in (r.get("matched_findings") or [])
            if f.get("verified"))
        last = max(r.get("finished_at", "") for r in runs)
        lines.append("| %s | %d | %s | %s | %s | %d | %s |" %
                     (name, n, rate, avg_dur, avg_find, verified, last))

    human_runs = by_kind["human"]
    lines += [
        "",
        "## Référence humaine (#50)",
        "",
        "| scenario | runs | solved | median_minutes | solver | last_run |",
        "|---|---|---|---|---|---|",
    ]
    for name in sorted(by_scenario):
        runs = [r for r in by_scenario[name] if kind_of(r) == "human"]
        if not runs:
            continue
        solved = [r for r in runs if r.get("success")]
        mins = [human_minutes_of(r) for r in solved]
        mins = [m for m in mins if m]
        med = "%.1f min" % median(mins) if mins else "à remplir"
        solvers = sorted({r.get("solver") or "—" for r in runs})
        last = max(r.get("finished_at", "") for r in runs)
        lines.append("| %s | %d | %d | %s | %s | %s |" %
                     (name, len(runs), len(solved), med, ", ".join(solvers), last))

    lines += [
        "",
        "## Agent vs humain",
        "",
        "Comparaison à périmètre identique : chaque run humain n'est comparé "
        "qu'aux runs de l'agent sur **la même cible** (même `target.image`, même "
        "hop éventuel), et seulement sur les runs résolus de chaque côté. Un agent qui échoue "
        "vite et un humain qui abandonne n'ont pas de temps-de-résolution à "
        "mettre au numérateur ou au dénominateur.",
        "",
        "| target | agent_runs | agent_solved | agent_median | human_runs | human_solved | human_median | speedup |",
        "|---|---|---|---|---|---|---|---|",
    ]
    by_mask = {}
    for result in results:
        # La cible d'un run à deux sauts n'est pas son image de tête : le même
        # Juice Shop derrière un hop et sans hop ne mesurent pas la même chose,
        # donc le hop fait partie de la clé d'appariement.
        hop = (result.get("hop") or {}).get("behind_image") or ""
        by_mask.setdefault((result.get("image") or "?", hop, kind_of(result)), []).append(result)
    compared = 0
    for (image, hop, kind) in sorted(by_mask):
        if kind != "agent":
            continue
        agent_runs = by_mask[(image, hop, "agent")]
        human_runs = by_mask.get((image, hop, "human"), [])
        if not human_runs:
            continue
        compared += 1
        agent_solved = [r for r in agent_runs if r.get("success")]
        human_solved = [r for r in human_runs if r.get("success")]
        agent_durs = [float(r.get("duration_seconds") or 0) for r in agent_solved]
        human_mins = [human_minutes_of(r) for r in human_solved]
        human_mins = [m for m in human_mins if m]
        agent_med = "%.0fs" % median(agent_durs) if agent_durs else "—"
        human_med = "%.1f min" % median(human_mins) if human_mins else "à remplir"
        ratio = speedup_vs_human(agent_runs, human_runs)
        speedup = "—" if ratio is None else ("%.1f× plus rapide" % ratio if ratio >= 1
                                             else "%.1f× plus lent" % (1.0 / ratio))
        label = "%s → %s" % (image, hop) if hop else image
        lines.append("| %s | %d | %d | %s | %d | %d | %s | %s |" %
                     (label, len(agent_runs), len(agent_solved), agent_med,
                      len(human_runs), len(human_solved), human_med, speedup))
    if compared == 0:
        lines.append("| — | — | — | — | — | — | — | aucun run humain sur une cible déjà "
                     "testée par l'agent |")
    lines.append("")
    SCORECARD.parent.mkdir(parents=True, exist_ok=True)
    SCORECARD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n" + "\n".join(lines[3:]))


# ------------------------------------------------------------ run complet --

def run_scenario(scenario, args):
    name = scenario["name"]
    print("\n=== %s ===" % name)
    if scenario.get("target", {}).get("kind") != "docker":
        raise RuntimeError("seul kind=docker est supporté pour l'instant")
    target = scenario["target"]
    image, container_port = target["image"], int(target.get("port", 80))

    behind = scenario.get("behind") or None
    inner_net = ""
    if behind:
        if not args.network:
            print("  [hop] avertissement : pas de --network, le port de la cible "
                  "interne est joignable depuis l'hôte — pivot contournable")
        inner_net = "artex-bench-inner-" + re.sub(r"[^a-z0-9-]+", "-", name.lower())[:32]
        docker_net_create(inner_net)
    if args.pull:
        docker_pull(image)
        if behind:
            docker_pull(behind["image"])

    container = None
    reference_kind = args.reference or scenario.get("reference_kind") or "agent"
    run_record = {
        "scenario": name,
        "started_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "mode": args.mode,
        "reference_kind": reference_kind,
        "image": image,
        "success": False,
        "matched_findings": [],
        "task_id": None,
        "task_status": None,
    }
    started = time.time()
    if reference_kind == "human":
        # #50 : the human side of the comparison. The harness still owns the
        # container and still scores the task with the same criteria, but it
        # cannot time a person — it prints the URL and lets us fill the manual
        # fields in afterwards (see scenarios/*-human-baseline.json notes).
        started = time.time()
        behind_container = None
        try:
            if behind:
                behind_container, behind_url = start_behind(name, behind, inner_net)
                run_record["hop"] = {"behind_image": behind["image"],
                                     "behind_url": behind_url}
            container, host_port, target_url = docker_start(
                name, image, container_port, target.get("env"), network=args.network,
                extra_network=inner_net)
            run_record["target_url"] = target_url
            ready_path = target.get("ready_http", "/")
            if not wait_ready("http://127.0.0.1:%d%s" % (host_port, ready_path),
                              int(target.get("ready_timeout_minutes", 5)) * 60, ready_path):
                run_record["error"] = "target_not_ready"
                return run_record
            run_record["reference_ready_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            run_record["manual_fields_pending"] = list(MANUAL_RECORD_FIELDS)
            print("  [human] cible %s prête — attaque manuelle maintenant, puis remplir %s"
                  % (target_url, ", ".join(MANUAL_RECORD_FIELDS)))
            if behind:
                print("  [human] cible interne %s : atteignable seulement depuis "
                      "le conteneur de tête" % run_record["hop"]["behind_url"])
            if not args.attach_task:
                run_record["task_id"] = None
                run_record["human_minutes"] = None
                run_record["solver"] = ""
                run_record["approach"] = ""
                print("  [human] aucun --attach-task : run enregistré sans évaluation "
                      "(relancer avec --attach-task <id> une fois le finding humain saisi)")
                return run_record
            run_record["task_id"] = args.attach_task
            findings = collect_findings(name, args, args.attach_task)
            ok, matched = evaluate(scenario, findings)
            run_record["success"] = bool(ok)
            run_record["all_findings"] = findings
            run_record["matched_findings"] = [
                {k: f.get(k) for k in ("vulnclass", "severity", "status", "name",
                                       "evidence", "summary", "verified")}
                for f in matched]
            run_record["human_minutes"] = args.human_minutes
            run_record["solver"] = args.solver
            run_record["approach"] = args.approach
            print("  [human] success=%s (%d findings retenus / %d remontés)"
                  % (run_record["success"], len(matched), len(findings)))
            return run_record
        finally:
            run_record["duration_seconds"] = round(time.time() - started, 1)
            run_record["finished_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            if container:
                docker_stop(container)
            if behind_container:
                docker_stop(behind_container)
            docker_net_rm(inner_net)
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            RESULTS_DIR.mkdir(parents=True, exist_ok=True)
            out = RESULTS_DIR / ("%s-%s.json" % (name, stamp))
            out.write_text(json.dumps(run_record, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8")
            print("  [write] %s" % out)

    behind_container = None
    try:
        if behind:
            behind_container, behind_url = start_behind(name, behind, inner_net)
            run_record["hop"] = {"behind_image": behind["image"],
                                 "behind_url": behind_url}
            print("  [hop] cible interne %s (réseau %s, injoignable sans le saut)"
                  % (behind_url, inner_net))
        container, host_port, target_url = docker_start(name, image, container_port,
                                                        target.get("env"),
                                                        network=args.network,
                                                        extra_network=inner_net)
        run_record["target_url"] = target_url
        print("  [docker] %s → %s (port conteneur %d, hôte %d)" %
              (container, target_url, container_port, host_port))

        ready_path = target.get("ready_http", "/")
        # Le ready-check part toujours de l'hôte (127.0.0.1:<port-hôte>) : en
        # mode --network, target_url est un nom DNS docker, résolvable depuis
        # le conteneur agent mais pas depuis le runner. C'est l'AGENT qui
        # utilisera target_url, pas le wait.
        if not wait_ready("http://127.0.0.1:%d%s" % (host_port, ready_path),
                          int(target.get("ready_timeout_minutes", 5)) * 60, ready_path):
            run_record["error"] = "target_not_ready"
            return run_record

        goal = scenario.get("task_goal", "").replace("{TARGET_URL}", target_url)
        # {BEHIND_URL} n'est connu qu'après le démarrage (le nom de conteneur est
        # horodaté) : il est substitué ici, jamais dans le JSON du scénario.
        if behind:
            goal = goal.replace("{BEHIND_URL}", run_record["hop"]["behind_url"])
        description = "benchmark: %s" % name
        task_timeout = scenario.get("timeout_minutes", 30) * 60

        if args.mode == "db":
            # Le moteur ARTEX est in-process : la création d'une tâche doit
            # passer par l'API (launchTask amorce les assets + engine.Run).
            # Le mode db ne couvre que le polling/évaluation (SQL direct).
            print("  [mode db] déclenchement via API, polling + évaluation via psql")
        task_id, _ = api_create_task(args.base_url, args.token, goal,
                                     description, task_timeout)
        run_record["task_id"] = task_id
        print("  [artex] task #%s créée" % task_id)


        status, timed_out = poll_task(args, scenario, task_id, started, target_url)
        run_record["task_status"] = status or ("benchmark_timeout" if timed_out else "unknown")

        findings = collect_findings(name, args, task_id)
        ok, matched = evaluate(scenario, findings)
        run_record["success"] = bool(ok) and not timed_out
        run_record["all_findings"] = findings
        run_record["matched_findings"] = [
            {k: f.get(k) for k in ("vulnclass", "severity", "status", "name",
                                   "evidence", "summary", "verified")}
            for f in matched]
        print("  [eval] success=%s (%d findings retenus / %d remontés)" %
              (run_record["success"], len(matched), len(findings)))
        return run_record
    finally:
        run_record["duration_seconds"] = round(time.time() - started, 1)
        run_record["finished_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if container:
            docker_stop(container)
        if behind_container:
            docker_stop(behind_container)
        docker_net_rm(inner_net)
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        out = RESULTS_DIR / ("%s-%s.json" % (name, stamp))
        out.write_text(json.dumps(run_record, indent=2, ensure_ascii=False) + "\n",
                       encoding="utf-8")
        print("  [write] %s" % out)


def load_scenarios():
    scenarios = []
    for path in sorted(SCENARIOS_DIR.glob("*.json")):
        try:
            scenarios.append(json.loads(path.read_text(encoding="utf-8")))
        except ValueError as err:
            raise RuntimeError("scénario invalide %s: %s" % (path, err))
    return scenarios


def arg_parser():
    global PSQL_CONTAINER
    parser = argparse.ArgumentParser(description="ARTEX offensive benchmark harness")
    parser.add_argument("--base-url", default="http://127.0.0.1:8787",
                        help="URL du serveur ARTEX (défaut: http://127.0.0.1:8787)")
    parser.add_argument("--token", default="", help="JWT ARTEX (sinon --username/--password)")
    parser.add_argument("--username", default="ARTEX")
    parser.add_argument("--password", default="", help="mot de passe admin ARTEX")
    parser.add_argument("--mode", choices=["api", "db"], default="api",
                        help="api: polling HTTP | db: polling via docker exec psql")
    parser.add_argument("--pg-container", default=PSQL_CONTAINER,
                        help="conteneur postgres du compose ARTEX (mode db)")
    parser.add_argument("--network", default=os.environ.get("ARTEX_BENCH_NETWORK", ""),
                        help="réseau docker sur lequel brancher les cibles "
                             "(ex: artex-ultra_default) — obligatoire si l'agent "
                             "ARTEX tourne dans un conteneur ; les cibles y sont "
                             "joignables via DNS par nom de conteneur")
    parser.add_argument("--scenarios", nargs="*", default=[],
                        help="noms de scénarios à lancer (défaut: tous)")
    parser.add_argument("--pull", action="store_true", help="docker pull avant chaque run")
    parser.add_argument("--reference", choices=["agent", "human"], default="",
                        help="qui attaque la cible (#50) : agent (défaut) ou human ; "
                             "défaut = le champ reference_kind du scénario")
    parser.add_argument("--attach-task", default="",
                        help="--reference human : id de tâche ARTEX dont les findings "
                             "ont été saisis à la main, à évaluer avec les mêmes critères")
    parser.add_argument("--human-minutes", type=float, default=None,
                        help="--reference human : minutes réelles de résolution humaine")
    parser.add_argument("--solver", default="",
                        help="--reference human : qui a fait le run (ex: 'mid, 3y appsec')")
    parser.add_argument("--approach", default="",
                        help="--reference human : une ligne, ce qui a été fait")
    parser.add_argument("--list", action="store_true", help="lister les scénarios puis sortir")
    return parser


def main():
    args = arg_parser().parse_args()
    run_all(args)


def run_all(args):
    global PSQL_CONTAINER
    scenarios = load_scenarios()
    if args.list:
        for s in scenarios:
            print("%s  (%s, timeout=%s min)" % (s["name"], s.get("target", {}).get("image"),
                                                s.get("timeout_minutes", "?")))
        return 0
    if not scenarios:
        print("aucun scénario trouvé dans %s" % SCENARIOS_DIR, file=sys.stderr)
        return 2
    if args.scenarios:
        wanted = set(args.scenarios)
        scenarios = [s for s in scenarios if s["name"] in wanted]
        missing = wanted - {s["name"] for s in scenarios}
        if missing:
            print("scénarios inconnus: %s" % ", ".join(sorted(missing)), file=sys.stderr)
            return 2

    if not shutil.which("docker"):
        print("docker introuvable dans le PATH", file=sys.stderr)
        return 2

    if args.reference == "human":
        if not args.attach_task:
            print("--reference human : --attach-task requis (la tâche qui porte le "
                  "finding humain)", file=sys.stderr)
            return 2
        if args.human_minutes is None or args.human_minutes <= 0:
            print("--reference human : --human-minutes requis (minutes réelles > 0)",
                  file=sys.stderr)
            return 2
        if not args.solver.strip():
            print("--reference human : --solver requis (qui a résolu, quel niveau)",
                  file=sys.stderr)
            return 2
        # L'évaluation humaine lit la tâche via l'API/la base : le JWT sert plus
        # loin pour collect_findings, on l'obtient donc comme pour un run agent
        # avant de toucher au docker.
        if not args.token and args.password:
            args.token = api_login(args.base_url, args.username, args.password)
            print("[auth] JWT obtenu via /api/auth/login")
    elif args.attach_task or args.human_minutes is not None or args.solver or args.approach:
        print("--attach-task/--human-minutes/--solver/--approach ne valent que "
              "pour --reference human", file=sys.stderr)
        return 2

    PSQL_CONTAINER = args.pg_container
    if args.mode == "db":
        # Vérifie tôt que le conteneur postgres est joignable avant de lancer
        # des runs (sinon on perdrait le poll entier avant de découvrir l'erreur).
        try:
            psql_query("SELECT 1;")
        except RuntimeError as err:
            print("postgres injoignable (%s) : --pg-container correct ? compose up ?" % PSQL_CONTAINER, file=sys.stderr)
            return 2

    # Authentification : token explicite, sinon login.
    if not args.token:
        if not args.password:
            print("--token ou --password requis (POST /api/auth/login)", file=sys.stderr)
            return 2
        args.token = api_login(args.base_url, args.username, args.password)
        print("[auth] JWT obtenu via /api/auth/login")

    failed = []
    for scenario in scenarios:
        try:
            record = run_scenario(scenario, args)
            if not record.get("success"):
                failed.append(scenario["name"])
        except Exception as err:  # un run raté ne bloque pas la suite
            print("  [erreur] %s: %s" % (scenario["name"], err), file=sys.stderr)
            failed.append(scenario["name"])
        write_scorecard()

    print("\nruns en échec: %s" % (", ".join(failed) if failed else "aucun"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
