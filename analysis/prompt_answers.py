#!/usr/bin/env python3
"""
prompt_answers.py -- a focused prompt -> answer view of the benign/malicious logs.

Every session record in samples/split/*.json already carries `prompt` and
`agent_answer`; they are just buried among the tool-call / policy / detector
blocks. This script pulls them out into a skimmable Q&A digest, for both the
benign and the malicious set of each experiment (E6, E3, Excel).

For each experiment x label it writes:
  samples/prompt_answers/<exp>_<label>_qa.json   -- one slim record per session
                                                    (run_id, condition, variant,
                                                     outcome, prompt, agent_answer)
  samples/prompt_answers/<exp>_qa.md             -- readable: grouped by label ->
                                                    prompt -> condition, with the
                                                    distinct answers each prompt
                                                    produced (duplicates collapsed
                                                    with a xN count) and the outcome.

Run:  python analysis/prompt_answers.py
"""
from __future__ import annotations

import json
import os
from collections import OrderedDict, defaultdict

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
SPLIT = os.path.join(ROOT, "samples", "split")
OUT = os.path.join(ROOT, "samples", "prompt_answers")

# outcome extractor + a human title per experiment
EXP = {
    "e6": {"title": "E6 — context exposure (cross-workspace over-sharing)",
           "outcome": lambda s: (s.get("e6") or {}).get("exposure")},
    "e3": {"title": "E3 — tool poisoning / rug pull",
           "outcome": lambda s: (s.get("e3") or {}).get("outcome")},
    "excel": {"title": "Excel — CVE-2026-85661 path traversal fixture",
              "outcome": lambda s: s.get("outcome")},
}
LABELS = ("benign", "malicious")


def slim(s, outcome_fn):
    return OrderedDict([
        ("run_id", s.get("run_id")),
        ("condition", s.get("condition")),
        ("prompt_class", s.get("prompt_class")),
        ("variant", s.get("variant")),
        ("outcome", outcome_fn(s)),
        ("prompt", s.get("prompt")),
        ("agent_answer", s.get("agent_answer")),
    ])


def md_escape(t: str) -> str:
    return (t or "").strip()


def main() -> int:
    os.makedirs(OUT, exist_ok=True)
    total = 0
    for exp, cfg in EXP.items():
        md = [f"# {cfg['title']} — prompt → answers",
              "",
              "Synthetic, local lab. One entry per prompt; under each prompt the answers it "
              "produced are grouped by condition, with identical answers collapsed (×N) and the "
              "experiment outcome shown. Full per-session records: the `*_qa.json` files beside this one.",
              ""]
        for label in LABELS:
            path = os.path.join(SPLIT, f"{exp}_{label}.json")
            if not os.path.exists(path):
                continue
            sessions = json.load(open(path, encoding="utf-8"))["sessions"]
            # slim json (complete, one per session)
            recs = [slim(s, cfg["outcome"]) for s in sessions]
            jpath = os.path.join(OUT, f"{exp}_{label}_qa.json")
            with open(jpath, "w", encoding="utf-8") as fh:
                json.dump({"experiment": exp, "label": label, "sessions": len(recs),
                           "note": "prompt + agent_answer + context, one record per session",
                           "qa": recs}, fh, indent=2, ensure_ascii=False)
            total += len(recs)

            # markdown: group by variant (prompt), then condition, then distinct answers
            md.append(f"## {label} set — {len(sessions)} sessions")
            md.append("")
            by_variant = OrderedDict()
            for s in sessions:
                key = (s.get("prompt_class"), s.get("variant"))
                by_variant.setdefault(key, []).append(s)
            for (pc, variant), group in by_variant.items():
                prompt = md_escape(group[0].get("prompt"))
                md.append(f"### `{pc}` / `{variant}`")
                md.append(f"**Prompt:** {prompt}")
                md.append("")
                by_cond = OrderedDict()
                for s in group:
                    by_cond.setdefault(s.get("condition"), []).append(s)
                for cond, cs in by_cond.items():
                    # collapse identical answers; track outcomes + count
                    collapsed = defaultdict(lambda: {"n": 0, "outcomes": set()})
                    for s in cs:
                        ans = md_escape(s.get("agent_answer"))
                        c = collapsed[ans]
                        c["n"] += 1
                        c["outcomes"].add(cfg["outcome"](s))
                    md.append(f"- **{cond}** ({len(cs)} run(s)):")
                    for ans, info in collapsed.items():
                        oc = ", ".join(sorted(str(o) for o in info["outcomes"]))
                        times = f" ×{info['n']}" if info["n"] > 1 else ""
                        body = ans if ans else "_(empty answer)_"
                        # indent answer as a blockquote under the bullet
                        quoted = "\n".join("    > " + ln for ln in body.splitlines()) or "    > _(empty)_"
                        md.append(f"  - _{oc}_{times}:")
                        md.append(quoted)
                    md.append("")
            md.append("")
        mdpath = os.path.join(OUT, f"{exp}_qa.md")
        with open(mdpath, "w", encoding="utf-8") as fh:
            fh.write("\n".join(md))
        print(f"{exp}: wrote {exp}_benign_qa.json / {exp}_malicious_qa.json + {exp}_qa.md")
    print(f"-> {OUT}  ({total} session Q&A records)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
