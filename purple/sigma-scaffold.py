#!/usr/bin/env python3
"""Validate Sigma rule candidates without a YAML library (regex structural checks).

Checks performed on purple/report.json (or a single YAML file):
  - required keys: title, id, status, description, logsource, detection
  - logsource has product/service/category
  - detection has a selection block and a condition line
  - condition references at least one selection name
  - tags include at least one attack.* MITRE tag
  - basic YAML sanity: indentation, no tabs, no unquoted colons in values

Usage:
    sigma-scaffold.py purple/report.json
    sigma-scaffold.py rule.yaml
"""

import json
import os
import re
import sys

REQUIRED = ["title", "id", "status", "description", "logsource", "detection"]
LOGSOURCE_KEYS = ["product", "service", "category"]


def _extract_yaml(yaml_text):
    """Pull top-level 'key: ...' scalars and the logsource/detection sub-blocks."""
    errors = []
    stripped = yaml_text.replace("\t", "    ")
    if "\t" in yaml_text:
        errors.append("tabs found in YAML (use spaces)")
    lines = [l.rstrip() for l in stripped.splitlines()]
    top = {}
    for i, line in enumerate(lines):
        if not line or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9_]*):\s*(.*)$", line)
        if m and not line.startswith((" ", "-")):
            top[m.group(1)] = m.group(2).strip()
        elif (line.startswith(" ") and ":" in line
              and not line.lstrip().startswith(("-", "#"))
              and not re.match(r"^\s{2,}[A-Za-z_]", line)):
            errors.append(f"line {i+1}: suspicious indentation / unquoted value: {line.strip()[:60]}")
    # logsource / detection blocks
    def block(key):
        out, inside = [], False
        for line in lines:
            if re.match(rf"^{key}:", line):
                inside = True
                continue
            if inside:
                if line and not line.startswith(" "):
                    break
                out.append(line)
        return out

    return top, block("logsource"), block("detection"), errors


def validate(text):
    errors, warnings = [], []
    if not text.strip():
        return ["empty sigma rule"], warnings
    top, logsrc, det, struct_err = _extract_yaml(text)
    errors.extend(struct_err)
    for key in REQUIRED:
        if key not in top:
            errors.append(f"missing required key: {key}")
    if logsrc:
        blob = "\n".join(logsrc)
        for key in LOGSOURCE_KEYS:
            if not re.search(rf"^\s+{key}:\s*\S", blob, re.M):
                errors.append(f"logsource missing: {key}")
    else:
        errors.append("logsource block not found")
    if det:
        names = set()
        has_condition = False
        for line in det:
            m = re.match(r"^\s{2}([A-Za-z_][A-Za-z0-9_]*):\s*$", line)
            if m:
                names.add(m.group(1))
            if re.match(r"^\s{2}condition:\s*\S", line):
                has_condition = True
        if not names:
            errors.append("detection has no selection blocks")
        if not has_condition:
            errors.append("detection has no condition line")
        else:
            cond = next((l for l in det if re.match(r"^\s{2}condition:", l)), "")
            if not any(n in cond for n in names):
                errors.append("condition does not reference any selection block")
    else:
        errors.append("detection block not found")
    if not any(re.search(r"^\s+-\s+attack\.", l) for l in text.splitlines()):
        warnings.append("no attack.* MITRE tag found")
    if "falsepositives" not in top:
        warnings.append("missing falsepositives section")
    if "level" not in top:
        warnings.append("missing severity level")
    return errors, warnings


def main(argv=None):
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print(__doc__)
        return 1
    path = args[0]
    texts = []
    if path.endswith(".json"):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and data.get("sigma_rule_yaml"):
            texts.append(data["sigma_rule_yaml"])
        elif isinstance(data, list):
            texts = [d.get("sigma_rule_yaml", "") for d in data]
    else:
        with open(path, "r", encoding="utf-8") as fh:
            texts = [fh.read()]
    rc = 0
    for idx, text in enumerate(texts, 1):
        errors, warnings = validate(text)
        name = path if len(texts) == 1 else f"{path}[{idx}]"
        if errors:
            rc = 2
            print(f"[✗] {name}: {len(errors)} error(s)")
            for e in errors:
                print(f"    - {e}")
        else:
            print(f"[✓] {name}: structurally valid Sigma candidate")
        for w in warnings:
            print(f"    (warn) {w}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
