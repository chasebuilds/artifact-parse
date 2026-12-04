"""Frosted-glass HTML timeline (single self-contained file)."""

from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import Path

from .timeline import Event

CSS = """
:root{--wall:#cdb9a3;--wall-2:#e9ddcf;--wood:#6b4a33;--wood-2:#8a6447;--floor:#b89a80;--glow:#fff6e6;
--leaf:#6f7f52;--ink:#2a2019;--ink-2:rgba(42,32,25,.62);--glass:rgba(255,250,244,.20);
--glass-edge:rgba(255,255,255,.55);--card:rgba(255,252,248,.52);--card-hi:rgba(255,255,255,.78);
--shadow:rgba(70,40,20,.22);--me:#e2583a;--solid:#2a2019;--solid-fg:#fbf5ee;
--f-ui:"Onest","Segoe UI",system-ui,sans-serif;--f-num:"Geist Mono",ui-monospace,"Cascadia Mono",monospace;
--r-lg:28px;--r-md:18px;--r-pill:999px}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--wall:#2a1f19;--wall-2:#3b2c22;
--wood:#1d140e;--wood-2:#33241a;--floor:#241a14;--glow:#ffb867;--leaf:#2f3a24;--ink:#f6ece2;
--ink-2:rgba(246,236,226,.66);--glass:rgba(34,24,18,.32);--glass-edge:rgba(255,255,255,.14);
--card:rgba(48,36,28,.55);--card-hi:rgba(70,54,42,.75);--shadow:rgba(0,0,0,.45);--me:#ff7a55;
--solid:#f6ece2;--solid-fg:#2a2019;color-scheme:dark}}
:root[data-theme="dark"]{--wall:#2a1f19;--wall-2:#3b2c22;--wood:#1d140e;--wood-2:#33241a;--floor:#241a14;
--glow:#ffb867;--leaf:#2f3a24;--ink:#f6ece2;--ink-2:rgba(246,236,226,.66);--glass:rgba(34,24,18,.32);
--glass-edge:rgba(255,255,255,.14);--card:rgba(48,36,28,.55);--card-hi:rgba(70,54,42,.75);
--shadow:rgba(0,0,0,.45);--me:#ff7a55;--solid:#f6ece2;--solid-fg:#2a2019;color-scheme:dark}
*{box-sizing:border-box}html,body{min-height:100%;margin:0}
body{background:var(--wall);color:var(--ink);font-family:var(--f-ui);font-size:14px;line-height:1.5}
.room{position:fixed;inset:0;z-index:0;overflow:hidden;background:radial-gradient(60% 50% at 78% 18%,var(--glow),transparent 70%),
linear-gradient(180deg,var(--wall-2) 0%,var(--wall) 62%,var(--floor) 62.2%,var(--floor) 100%)}
.room i{position:absolute;display:block}
.room .panel{left:0;top:0;width:13%;height:70%;background:repeating-linear-gradient(90deg,var(--wood) 0 18px,var(--wood-2) 18px 22px)}
.room .shelf{right:6%;top:8%;width:30%;height:46%;border-radius:6px;background:linear-gradient(180deg,var(--wood-2),var(--wood))}
.room .screen{right:9%;top:11%;width:24%;height:30%;border-radius:6px;background:repeating-linear-gradient(180deg,var(--glow) 0 6px,var(--wall-2) 6px 12px);opacity:.85}
.room .lamp{left:26%;top:18%;width:160px;height:160px;border-radius:50%;background:radial-gradient(circle,var(--glow) 0%,transparent 65%)}
.room .plant{right:2%;bottom:14%;width:120px;height:240px;border-radius:60px 60px 20px 20px;background:radial-gradient(ellipse at 50% 30%,var(--leaf),transparent 70%)}
.glass{background:var(--glass);-webkit-backdrop-filter:blur(26px) saturate(150%);backdrop-filter:blur(26px) saturate(150%);
border:1px solid var(--glass-edge);box-shadow:inset 0 1px 0 var(--glass-edge),0 24px 60px -20px var(--shadow)}
.card{background:var(--card);border:1px solid var(--glass-edge);border-radius:var(--r-md)}
.app{position:relative;z-index:1;max-width:1180px;margin:0 auto;display:flex;flex-direction:column;gap:14px;padding:18px 16px 60px}
.bar{display:flex;align-items:center;gap:12px;padding:7px 8px;border-radius:var(--r-pill);flex-wrap:wrap}
.who{display:flex;align-items:center;gap:10px;font-weight:600;font-size:13px}
.who b{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;background:var(--solid);color:var(--solid-fg);font-size:11px}
.pills{display:flex;gap:6px;flex-wrap:wrap;margin-left:auto}
.pills button{font:inherit;font-size:12px;padding:6px 12px;border-radius:var(--r-pill);border:1px solid var(--glass-edge);background:var(--card);color:var(--ink);cursor:pointer}
.pills button[aria-pressed="true"]{background:var(--solid);color:var(--solid-fg)}
.stage{border-radius:var(--r-lg);padding:clamp(16px,3vw,30px)}
h1{margin:0;font-size:clamp(22px,3.4vw,32px);font-weight:600;letter-spacing:-.025em}
.sub{margin:4px 0 16px;color:var(--ink-2)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:16px}
.tile{padding:14px 16px}.tile .lbl{font-size:12px;color:var(--ink-2)}.tile .big{font-size:26px;font-family:var(--f-num)}
input[type=search]{width:100%;font:inherit;padding:9px 14px;border-radius:var(--r-pill);border:1px solid var(--glass-edge);background:var(--card);color:var(--ink);margin-bottom:12px}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--glass-edge);vertical-align:top}
th{font-size:12px;color:var(--ink-2);font-weight:600}
td.ts{font-family:var(--f-num);white-space:nowrap}
td.d{word-break:break-word}
.tag{font-family:var(--f-num);font-size:11px;padding:2px 8px;border-radius:var(--r-pill);background:var(--card-hi);white-space:nowrap}
.err{color:var(--me)}
"""

JS = """
const rows=[...document.querySelectorAll('tbody tr')];let kind='all';
const q=document.getElementById('q');
function apply(){const t=q.value.toLowerCase();for(const r of rows){
const ok=(kind==='all'||r.dataset.a.startsWith(kind))&&(!t||r.textContent.toLowerCase().includes(t));
r.hidden=!ok}}
document.querySelectorAll('.pills button').forEach(b=>b.onclick=()=>{kind=b.dataset.k;
document.querySelectorAll('.pills button').forEach(x=>x.setAttribute('aria-pressed',x===b));apply()});
q.oninput=apply;
"""


def write_html(events: list[Event], errors: list[str], path: Path) -> None:
    counts = Counter(e.artifact.split(":")[0] for e in events)
    kinds = ["all", *sorted(counts)]
    span = f"{events[0].timestamp_utc} to {events[-1].timestamp_utc}" if events else "no events"
    tiles = "".join(
        f'<div class="card tile"><div class="lbl">{escape(k)}</div><div class="big">{n}</div></div>'
        for k, n in [("events", len(events)), *sorted(counts.items())])
    pills = "".join(
        f'<button data-k="{escape(k)}" aria-pressed="{str(k == "all").lower()}">{escape(k)}</button>'
        for k in kinds)
    body = "".join(
        f'<tr data-a="{escape(e.artifact)}"><td class="ts">{escape(e.timestamp_utc)}</td>'
        f'<td><span class="tag">{escape(e.artifact)}</span></td><td>{escape(e.event_type)}</td>'
        f'<td>{escape(e.source)}</td><td class="d">{escape(e.detail)}</td></tr>'
        for e in events)
    errs = "".join(f'<p class="err">{escape(x)}</p>' for x in errors)
    path.write_text(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Artifact Timeline</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Onest:wght@400;600&family=Geist+Mono&display=swap">
<style>{CSS}</style></head><body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="screen"></i><i class="lamp"></i><i class="plant"></i></div>
<div class="app">
<nav class="bar glass"><span class="who"><b>AP</b>artifact-parse</span><div class="pills">{pills}</div></nav>
<main class="stage glass">
<h1>Artifact timeline</h1><p class="sub">{len(events)} events, {escape(span)} (UTC)</p>
<div class="tiles">{tiles}</div>{errs}
<input id="q" type="search" placeholder="Filter events" aria-label="Filter events">
<div class="scroll"><table><thead><tr><th>Timestamp (UTC)</th><th>Artifact</th><th>Event</th><th>Source</th><th>Detail</th></tr></thead>
<tbody>{body}</tbody></table></div>
</main></div><script>{JS}</script></body></html>
""", encoding="utf-8")
