#!/usr/bin/env python3
"""Fail when a statement that several Identity Center inline policies share has
drifted between them. Each shared statement is kept, word for word, in every policy
that uses it, so a permission set can be pasted by hand; this keeps the copies equal.

Run from the repository root (make lint does).
"""
import json
import sys
from pathlib import Path

POLICIES = Path("identity-center/policies")

# Sid prefix or exact Sid -> the policies that must hold identical copies
SHARED = {
    "Bastion": ["BastionUser.json", "NetworkingEngineer.json"],
    "DenySecretValues": ["DeveloperReadOnly.json", "ExternalDeveloper.json", "NetworkingEngineer.json"],
    "DenySecureStringDecryption": ["DeveloperReadOnly.json", "ExternalDeveloper.json", "NetworkingEngineer.json"],
}


def statements(name, sid):
    doc = json.loads((POLICIES / name).read_text())
    return [s for s in doc["Statement"] if s.get("Sid", "").startswith(sid)]


problems = []
for sid, names in SHARED.items():
    first = statements(names[0], sid)
    if not first:
        problems.append(f"{names[0]}: no statement {sid}*")
    for name in names[1:]:
        if statements(name, sid) != first:
            problems.append(f"{name}: the {sid}* statements differ from {names[0]}'s")
if problems:
    sys.exit("shared statements:\n  " + "\n  ".join(problems))
