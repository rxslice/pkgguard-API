"""Render docs/demo.svg: an animated terminal replay of real pkgguard output.

Usage: python scripts/make_demo_svg.py demo1.txt demo2.txt > docs/demo.svg
Each input file is the captured stdout of the command listed in COMMANDS (same order).
"""
import sys, textwrap, html

COMMANDS = ["pkgguard check -e npm react-codeshift react",
            'pkgguard scan-command "pip install requests huggingface-cli"']
COLS, CW, LH, PAD, TOP = 104, 8.4, 19, 22, 46
TYPE_CPS, LINE_GAP, HOLD = 28.0, 0.045, 5.0

def wrap(line):
    if len(line) <= COLS: return [line]
    indent = len(line) - len(line.lstrip())
    hang = " " * (indent + 2)
    return textwrap.wrap(line, COLS, initial_indent="", subsequent_indent=hang, drop_whitespace=True,
                         break_long_words=False) or [line]

def colour(text):
    t = html.escape(text)
    for word, cls in (("BLOCK", "b"), ("ALLOW", "a"), ("REVIEW", "r")):
        if text.startswith(word):
            return f'<tspan class="{cls}">{word}</tspan>' + t[len(word):]
    if text.lstrip().startswith(">"): return f'<tspan class="m">{t}</tspan>'
    if "checked |" in text: return f'<tspan class="s">{t}</tspan>'
    return t

def main(paths):
    rows, t = [], 0.6  # (kind, text, start, typing_seconds)
    for cmd, path in zip(COMMANDS, paths):
        dur = len(cmd) / TYPE_CPS
        rows.append(("cmd", cmd, t, dur)); t += dur + 0.5
        for raw in open(path, encoding="utf-8").read().rstrip("\n").split("\n"):
            for part in wrap(raw):
                rows.append(("out", part, t, 0)); t += LINE_GAP
        rows.append(("out", "", t, 0)); t += 1.4
    total = t + HOLD
    height = TOP + LH * len(rows) + PAD
    width = int(PAD * 2 + CW * (COLS + 2))
    pct = lambda s: f"{100 * s / total:.3f}%"
    css, body = [], []
    for i, (kind, text, start, dur) in enumerate(rows):
        y = TOP + LH * (i + 1)
        css.append(f"@keyframes s{i}{{0%,{pct(start)}{{opacity:0}}{pct(start + 0.001)},100%{{opacity:1}}}}"
                   f"#l{i}{{animation:s{i} {total:.2f}s step-end infinite}}")
        if kind == "cmd":
            w = CW * (len(text) + 2)
            css.append(f"@keyframes w{i}{{0%,{pct(start)}{{width:0}}{pct(start + dur)},100%{{width:{w:.1f}px}}}}"
                       f"#c{i}{{animation:w{i} {total:.2f}s linear infinite}}")
            body.append(f'<clipPath id="k{i}"><rect id="c{i}" x="{PAD}" y="{y - LH + 4}" height="{LH}" width="0"/></clipPath>'
                        f'<text id="l{i}" x="{PAD}" y="{y}" clip-path="url(#k{i})"><tspan class="p">$ </tspan>{html.escape(text)}</text>')
        else:
            body.append(f'<text id="l{i}" x="{PAD}" y="{y}" xml:space="preserve">{colour(text)}</text>')
    print(f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="pkgguard blocking a hallucinated npm package and a hallucinated PyPI package">
<title>pkgguard demo: real output against the live npm and PyPI registries</title>
<style>
text{{font:14px ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;fill:#c9d1d9;white-space:pre}}
.p{{fill:#7ee787}}.b{{fill:#ff7b72;font-weight:700}}.a{{fill:#3fb950;font-weight:700}}.r{{fill:#d29922;font-weight:700}}.m{{fill:#ffa657}}.s{{fill:#8b949e}}
{"".join(css)}
@media (prefers-reduced-motion:reduce){{text,rect{{animation:none!important;opacity:1!important}}rect{{width:2000px!important}}}}
</style>
<rect width="100%" height="100%" rx="10" fill="#0d1117"/>
<circle cx="22" cy="20" r="6" fill="#ff5f56"/><circle cx="42" cy="20" r="6" fill="#ffbd2e"/><circle cx="62" cy="20" r="6" fill="#27c93f"/>
<text x="{width / 2}" y="25" text-anchor="middle" style="fill:#8b949e;font-size:12px">pkgguard — live registry data</text>
{"".join(body)}
</svg>''')

if __name__ == "__main__":
    main(sys.argv[1:])
