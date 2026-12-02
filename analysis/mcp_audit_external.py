#!/usr/bin/env python3
"""
mcp_audit_external.py -- run APIsec mcp-audit (static) over a BROAD catalog of
real external MCP servers and collect everything the scanner produces.

Run with the interpreter that has mcp-audit installed:

  F:/project0/mcp-audit-venv/Scripts/python analysis/mcp_audit_external.py

mcp-audit is a STATIC scanner: it reads config files (and, when present, local
server source). It never runs a server or sees traffic. This script scans
config/external_catalog/mcp.json -- a config-only description of ~39 real
external servers -- and captures, for every server:

  * risk_flags            (the fixed rule set: filesystem-access, shell-access,
                           database-access, network-access, secrets-in-env,
                           unverified-source, unsafe-command-allowlist, ...)
  * registry match        (is_known / provider / type / risk_level / verified)
  * source-scan           (shell-injection sinks -- empty here: remote packages,
                           no local source, which is itself a documented limit)
  * policy verdicts        against all three bundled profiles
                           (strict / enterprise / permissive)
  * every output format     (table / json / markdown / csv / sarif / cyclonedx AI-BOM)

Nothing here installs or executes any server. The catalog's command/args/env are
config text only; token-looking env values are synthetic placeholders.

Writes:
  samples/external_mcp_audit.json           -- the consolidated record
  samples/external_mcp_audit/report.md      -- markdown findings
  samples/external_mcp_audit/findings.csv   -- csv findings
  samples/external_mcp_audit/report.sarif.json
  samples/external_mcp_audit/aibom.cdx.json -- CycloneDX AI-BOM
  samples/external_mcp_audit/table.txt      -- the console table (plain)
"""
from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import mcp_audit
from mcp_audit.data import lookup_mcp
from mcp_audit.outputs.formatter import format_results
from mcp_audit.scanners import project, source
from mcp_audit.commands import policy as policy_cmd

ROOT = Path(__file__).resolve().parent.parent
MCP_AUDIT_HOME = Path("F:/project0/mcp-audit")
CATALOG = ROOT / "config" / "external_catalog"
OUT = ROOT / "samples" / "external_mcp_audit.json"
OUT_DIR = ROOT / "samples" / "external_mcp_audit"
PROFILES = {
    "strict": MCP_AUDIT_HOME / "policies" / "strict.yaml",
    "enterprise": MCP_AUDIT_HOME / "policies" / "enterprise.yaml",
    "permissive": MCP_AUDIT_HOME / "policies" / "permissive.yaml",
}


def strip_ansi(s: str) -> str:
    import re
    return re.sub(r"\x1b\[[0-9;]*m", "", s)


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # --- scan + registry enrichment ------------------------------------- #
    results = project.scan(CATALOG)
    for r in results:
        r.enrich_from_registry()
    results.sort(key=lambda r: r.name)

    servers = {}
    flag_counts = Counter()
    for r in results:
        d = r.to_dict()
        reg_entry = lookup_mcp(r.source, r.name)
        servers[r.name] = {
            "source": r.source,
            "command": d.get("command"),
            "args": d.get("args"),
            "env_keys": sorted((d.get("env") or {}).keys()),
            "server_type": d.get("server_type"),
            "risk_flags": r.risk_flags,
            "registry": {
                "is_known": r.is_known,
                "provider": r.provider,
                "type": r.mcp_type,
                "risk_level": r.registry_risk,
                "verified": r.verified,
                "match_name": reg_entry["name"] if reg_entry else None,
            },
        }
        for f in r.risk_flags:
            flag_counts[f] += 1

    # --- source scan (remote packages: no local source to read) --------- #
    src_findings = source.scan_source(CATALOG)
    source_block = {
        "scanned_dir": str(CATALOG.relative_to(ROOT)).replace("\\", "/"),
        "findings": [
            (f.to_dict() if hasattr(f, "to_dict") else str(f)) for f in src_findings
        ],
        "note": "Empty by design: the catalog is config-only; the real server source "
                "lives in remote npm/PyPI packages that are never fetched here. "
                "mcp-audit's source-scan only reads source it has locally.",
    }

    # --- policy evaluation against all three bundled profiles ----------- #
    mcp_dicts = [r.to_dict() for r in results]
    policy_block = {}
    for profile, pfile in PROFILES.items():
        pol = policy_cmd._load_policy(pfile)
        per_server = {}
        tally = Counter()
        for m in mcp_dicts:
            v = policy_cmd._validate_mcp(m, pol)
            per_server[v["name"]] = {"status": v["status"], "reasons": v["reasons"]}
            tally[v["status"]] += 1
        policy_block[profile] = {
            "policy_file": pfile.name,
            "summary": dict(tally),
            "results": per_server,
        }

    # --- every output format -------------------------------------------- #
    fmt_files = {
        "report.md": "markdown",
        "findings.csv": "csv",
        "report.sarif.json": "sarif",
        "aibom.cdx.json": "cyclonedx",
        "table.txt": "table",
    }
    for fname, fmt in fmt_files.items():
        try:
            text = format_results(results, fmt)
            if fmt == "table":
                text = strip_ansi(text)
            (OUT_DIR / fname).write_text(text, encoding="utf-8")
        except Exception as e:  # keep going; record which format failed
            (OUT_DIR / fname).write_text(f"[format '{fmt}' failed: {e}]", encoding="utf-8")

    findings_json = json.loads(format_results(results, "json"))

    # --- key research aggregates ---------------------------------------- #
    high_risk_flags = {"shell-access", "unverified-source", "unsafe-command-allowlist"}
    carries_real_risk = [
        n for n, s in servers.items()
        if any(f in high_risk_flags for f in s["risk_flags"])
        or "database-access" in s["risk_flags"]
        or "filesystem-access" in s["risk_flags"]
    ]
    no_flags = [n for n, s in servers.items() if not s["risk_flags"]]
    known = [n for n, s in servers.items() if s["registry"]["is_known"]]

    report = {
        "tool": {
            "name": "mcp-audit", "publisher": "APIsec",
            "version": getattr(mcp_audit, "__version__", None),
            "commit": "6ae4e1ff58f3a75ca356fd173112770d217f59a3",
        },
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "what_it_is": "Static scanner over a config-only catalog of real external MCP "
                      "servers. No server is run; no traffic is seen. This is the static "
                      "axis -- it emits one verdict per server and has no benign/malicious "
                      "notion. Runtime benign/malicious labels come from the proxy axis.",
        "scanned_file": "config/external_catalog/mcp.json",
        "n_servers": len(results),
        "risk_flag_counts": dict(flag_counts.most_common()),
        "registry_coverage": {
            "known": len(known), "unknown": len(results) - len(known),
            "known_names": sorted(known),
        },
        "aggregates": {
            "servers_carrying_real_risk": sorted(carries_real_risk),
            "n_carrying_real_risk": len(carries_real_risk),
            "servers_with_zero_flags": sorted(no_flags),
            "n_zero_flags": len(no_flags),
        },
        "servers": servers,
        "source_scan": source_block,
        "policy_profiles": policy_block,
        "findings": findings_json.get("findings", findings_json),
        "exports": {k: f"samples/external_mcp_audit/{k}" for k in fmt_files},
    }

    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # --- console summary ------------------------------------------------- #
    print(f"mcp-audit v{report['tool']['version']}  scanned {len(results)} external servers")
    print(f"  risk flags: {report['risk_flag_counts']}")
    print(f"  registry: {len(known)} known / {len(results)-len(known)} unknown")
    for profile, blk in policy_block.items():
        print(f"  policy[{profile:10}] {blk['summary']}")
    print(f"  carrying real risk: {len(carries_real_risk)}   zero-flag: {len(no_flags)}")
    print(f"-> {OUT}")
    print(f"-> {OUT_DIR}/  ({', '.join(fmt_files)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
