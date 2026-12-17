#!/usr/bin/env python3
"""
Generate vector PDFs (via pgfplots) for Figures 4 and 5:
  - figs/fig4_verification_latency.pdf
  - figs/fig5_invalid_goodput.pdf

Reads raw timing datasets from ./data/ and compiles standalone pgfplots PDFs.
"""
import csv
import math
import os
import random
import shutil
import statistics
import subprocess
from collections import defaultdict

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
OUT_FIGS = os.path.join(BASE_DIR, "figs")
BUILD_DIR = os.path.join(BASE_DIR, "_fig_build")
os.makedirs(BUILD_DIR, exist_ok=True)
os.makedirs(OUT_FIGS, exist_ok=True)

CURVES = [
    ("secp160r1", r"80-bit (\texttt{secp160r1} / Type-A)"),
    ("secp224r1", r"112-bit (\texttt{secp224r1} / Type-A)"),
    ("secp256r1", r"128-bit (\texttt{secp256r1} / Type-A)"),
]
NS = [1, 2, 4, 8, 16, 32, 64, 128]
RHOS = [0.0, 0.05, 0.10, 0.15, 0.20]


def load_csv_clean(path):
    with open(path, "rb") as f:
        text = f.read().replace(b"\x00", b"").decode("utf-8", errors="replace")
    return list(csv.DictReader(text.splitlines()))


def bootstrap_median_ci(vals, n_boot=5000, seed=42):
    rng = random.Random(seed)
    m = statistics.median(vals)
    k = len(vals)
    if k <= 1:
        return m, 0.0, 0.0
    boots = [statistics.median(rng.choices(vals, k=k)) for _ in range(n_boot)]
    boots.sort()
    lo = boots[int(0.025 * n_boot)]
    hi = boots[int(0.975 * n_boot)]
    return m, max(0.0, m - lo), max(0.0, hi - m)


def mean_ci95(vals):
    m = statistics.mean(vals)
    if len(vals) <= 1:
        return m, 0.0
    sd = statistics.stdev(vals)
    # t_0.975 for df=29 is 2.045, df=9 is 2.262
    tcrit = 2.045 if len(vals) >= 25 else 2.262
    half = tcrit * sd / math.sqrt(len(vals))
    return m, half


# ---------- Load Figure 4 data ----------
verif_data = defaultdict(list)  # (curve, scheme, n) -> [ms]

for r in load_csv_clean(os.path.join(DATA_DIR, "r2_fair_verif_raw.csv")):
    c, s = r.get("curve"), r.get("scheme")
    if c in ("secp160r1", "secp224r1", "secp256r1") and s in ("Ours (MSM)", "PPT-CLAMA (Opt.)", "PPT-CLAMA (Plain)"):
        try:
            verif_data[(c, s, int(r["n"]))].append(float(r["gw_verif_ms"]))
        except Exception:
            pass

for r in load_csv_clean(os.path.join(DATA_DIR, "gw_verif_latency_raw.csv")):
    c, s = r.get("curve"), r.get("scheme")
    if c in ("secp160r1", "secp224r1", "secp256r1") and s in ("BAEC", "BAME", "ECroA", "TPPA"):
        try:
            verif_data[(c, s, int(r["n"]))].append(float(r["gw_verif_ms"]))
        except Exception:
            pass

print("=== Verify Fig 4 n=1 and n=128 medians ===")
for c, _ in CURVES:
    m1 = statistics.median(verif_data[(c, "Ours (MSM)", 1)])
    m128 = statistics.median(verif_data[(c, "Ours (MSM)", 128)])
    opt128 = statistics.median(verif_data[(c, "PPT-CLAMA (Opt.)", 128)])
    pln128 = statistics.median(verif_data[(c, "PPT-CLAMA (Plain)", 128)])
    print(f"{c}: Ours(MSM) n=1={m1:.3f}ms, n=128={m128:.3f}ms (scaling={(m1*128)/m128:.2f}x); "
          f"PPT(Opt) n=128={opt128:.3f}ms ({opt128/m128:.2f}x); PPT(Plain) n=128={pln128:.3f}ms ({pln128/m128:.2f}x)")

FIG4_SERIES = [
    ("Ours (MSM)",        r"Ours (MSM)",        "color=red!78!black, very thick, mark=*, mark size=1.5pt"),
    ("PPT-CLAMA (Opt.)",  r"PPT-CLAMA (Opt.)",  "color=blue!80!black, thick, dashdotted, mark=diamond*, mark size=1.8pt"),
    ("PPT-CLAMA (Plain)", r"PPT-CLAMA (Plain)", "color=blue!55!gray, semithick, densely dotted, mark=diamond, mark size=1.7pt"),
    ("BAEC",              r"BAEC",              "color=orange!85!black, thick, dotted, mark=triangle*, mark size=1.8pt"),
    ("BAME",              r"BAME",              "color=teal!90!black, thick, dashed, mark=square*, mark size=1.4pt"),
    ("ECroA",             r"ECroA",             "color=magenta!80!black, thick, loosely dashed, mark=pentagon*, mark size=1.6pt"),
    ("TPPA",              r"TPPA",              "color=black!65, thick, densely dotted, mark=x, mark size=2.0pt"),
]

fig4_panels = []
for idx, (c, title) in enumerate(CURVES):
    plots = []
    for key, label, style in FIG4_SERIES:
        coords = []
        for n in NS:
            vals = verif_data[(c, key, n)]
            if not vals:
                continue
            med, err_lo, err_hi = bootstrap_median_ci(vals)
            coords.append(f"({n},{med:.4f}) +- ({err_lo:.4f},{err_hi:.4f})")
        coord_str = "\n      ".join(coords)
        leg_line = f"\\addlegendentry{{{label}}}" if idx == 0 else ""
        plots.append(
            f"    \\addplot[{style}, error bars/.cd, y dir=both, y explicit] coordinates {{\n"
            f"      {coord_str}\n    }};\n    {leg_line}"
        )
    ylabel = "ylabel={Verification latency (ms)}," if idx == 0 else "yticklabels={},"
    leg_opt = "legend to name=fig4legend," if idx == 0 else ""
    opts = [f"title={{{title}}}", ylabel] + ([leg_opt] if leg_opt else [])
    opts_str = ",\n    ".join(o.rstrip(",") for o in opts)
    panel = f"""  \\nextgroupplot[
    {opts_str}
  ]
""" + "\n".join(plots)
    fig4_panels.append(panel)

fig4_tex = r"""\documentclass[border=3pt]{standalone}
\usepackage{mathpazo}
\usepackage{pgfplots}
\pgfplotsset{compat=1.18}
\usepgfplotslibrary{groupplots}
\usetikzlibrary{calc}
\begin{document}
\begin{tikzpicture}
\begin{groupplot}[
  group style={
    group name=g,
    group size=3 by 1,
    horizontal sep=0.45cm,
  },
  width=5.6cm,
  height=5.0cm,
  xmode=log,
  ymode=log,
  log basis x=2,
  xmin=0.85, xmax=155,
  ymin=0.05, ymax=6500,
  ytick={0.1,1,10,100,1000},
  xtick={1,2,4,8,16,32,64,128},
  xticklabels={1,2,4,8,16,32,64,128},
  xlabel={Batch size $n$},
  grid=major,
  grid style={gray!22},
  tick label style={font=\scriptsize},
  label style={font=\footnotesize},
  title style={font=\footnotesize, yshift=-2pt},
  legend columns=4,
  legend style={
    font=\scriptsize,
    draw=gray!50,
    fill=white,
    legend cell align=left,
    /tikz/every even column/.append style={column sep=6pt},
  },
]
""" + "\n".join(fig4_panels) + r"""
\end{groupplot}
\node[anchor=north] at ($(g c2r1.south)-(0,0.85cm)$) {\pgfplotslegendfromname{fig4legend}};
\end{tikzpicture}
\end{document}
"""

with open(os.path.join(BUILD_DIR, "fig4_verification_latency.tex"), "w") as f:
    f.write(fig4_tex)

# ---------- Load Figure 5 data ----------
goodput_data = defaultdict(list)  # (curve, strategy, rho) -> [rps]

for r in load_csv_clean(os.path.join(DATA_DIR, "r2_invalid_patterns_raw.csv")):
    if r.get("pattern") != "uniform":
        continue
    c, s = r.get("curve"), r.get("scheme_strategy")
    if c in ("secp160r1", "secp224r1", "secp256r1"):
        try:
            goodput_data[(c, s, round(float(r["rho"]), 2))].append(float(r["e2e_goodput_rps"]))
        except Exception:
            pass

with open(os.path.join(DATA_DIR, "gw_invalid_goodput_raw.csv"), "rb") as f:
    raw_lines = f.read().replace(b"\x00", b"").decode("utf-8", errors="replace").splitlines()
for line in raw_lines[1:]:
    parts = line.split(",")
    if len(parts) < 6:
        continue
    c = parts[0].strip()
    if c not in ("secp160r1", "secp224r1", "secp256r1"):
        continue
    s = ",".join(parts[1:-4]).strip()
    try:
        rho = round(float(parts[-4]), 2)
        rps = float(parts[-1])
    except Exception:
        continue
    if s in ("BAEC (MSM, Split)", "BAME (MSM, Split)", "ECroA (Split)", "TPPA (Split)"):
        goodput_data[(c, s, rho)].append(rps)

print("\n=== Verify Fig 5 goodput at rho=0.00 and rho=0.20 ===")
for c, _ in CURVES:
    for s in ("Ours (MSM-Adapt.)", "Ours (Ind.)", "PPT-CLAMA (Opt.)", "BAEC (MSM, Split)", "BAME (MSM, Split)"):
        m0 = statistics.mean(goodput_data[(c, s, 0.0)]) if goodput_data[(c, s, 0.0)] else 0
        m20 = statistics.mean(goodput_data[(c, s, 0.20)]) if goodput_data[(c, s, 0.20)] else 0
        print(f"  {c} {s:20s}: rho=0% -> {m0:7.1f} rps, rho=20% -> {m20:7.1f} rps")

FIG5_SERIES = [
    ("Ours (MSM-Adapt.)", r"Ours (MSM-Adapt.)", "color=red!78!black, very thick, mark=*, mark size=1.5pt"),
    ("Ours (MSM-Split)",  r"Ours (MSM-Split)",  "color=red!45!white, thick, dashed, mark=triangle*, mark options={rotate=180}, mark size=1.6pt"),
    ("Ours (Ind.)",       r"Ours (Ind.)",       "color=red!45!black, thick, densely dotted, mark=+, mark size=1.8pt"),
    ("PPT-CLAMA (Opt.)",  r"PPT-CLAMA (Opt.)",  "color=blue!80!black, thick, dashdotted, mark=diamond*, mark size=1.8pt"),
    ("BAEC (MSM, Split)", r"BAEC (MSM-Split)",  "color=orange!85!black, thick, dotted, mark=triangle*, mark size=1.8pt"),
    ("BAME (MSM, Split)", r"BAME (MSM-Split)",  "color=teal!90!black, thick, dashed, mark=square*, mark size=1.4pt"),
    ("ECroA (Split)",     r"ECroA (Split)",     "color=magenta!80!black, thick, loosely dashed, mark=pentagon*, mark size=1.6pt"),
    ("TPPA (Split)",      r"TPPA (Split)",      "color=black!65, thick, densely dotted, mark=x, mark size=2.0pt"),
]

fig5_panels = []
for idx, (c, title) in enumerate(CURVES):
    plots = []
    for key, label, style in FIG5_SERIES:
        coords = []
        for rho in RHOS:
            vals = goodput_data[(c, key, rho)]
            if not vals:
                continue
            m, half = mean_ci95(vals)
            coords.append(f"({int(round(rho*100))},{m:.2f}) +- (0,{half:.2f})")
        coord_str = "\n      ".join(coords)
        leg_line = f"\\addlegendentry{{{label}}}" if idx == 0 else ""
        plots.append(
            f"    \\addplot[{style}, error bars/.cd, y dir=both, y explicit] coordinates {{\n"
            f"      {coord_str}\n    }};\n    {leg_line}"
        )
    ylabel = "ylabel={End-to-end goodput (requests/s)}," if idx == 0 else "yticklabels={},"
    leg_opt = "legend to name=fig5legend," if idx == 0 else ""
    opts = [f"title={{{title}}}", ylabel] + ([leg_opt] if leg_opt else [])
    opts_str = ",\n    ".join(o.rstrip(",") for o in opts)
    panel = f"""  \\nextgroupplot[
    {opts_str}
  ]
""" + "\n".join(plots)
    fig5_panels.append(panel)

fig5_tex = r"""\documentclass[border=3pt]{standalone}
\usepackage{mathpazo}
\usepackage{pgfplots}
\pgfplotsset{compat=1.18}
\usepgfplotslibrary{groupplots}
\usetikzlibrary{calc}
\begin{document}
\begin{tikzpicture}
\begin{groupplot}[
  group style={
    group name=g,
    group size=3 by 1,
    horizontal sep=0.45cm,
  },
  width=5.6cm,
  height=5.0cm,
  ymode=log,
  xmin=-1.2, xmax=21.2,
  ymin=15, ymax=65000,
  xtick={0,5,10,15,20},
  xticklabels={0\%,5\%,10\%,15\%,20\%},
  ytick={20,100,500,2000,10000,40000},
  yticklabels={20,100,500,2k,10k,40k},
  xlabel={Invalid-request ratio $\rho$},
  grid=major,
  grid style={gray!22},
  tick label style={font=\scriptsize},
  label style={font=\footnotesize},
  title style={font=\footnotesize, yshift=-2pt},
  legend columns=4,
  legend style={
    font=\scriptsize,
    draw=gray!50,
    fill=white,
    legend cell align=left,
    /tikz/every even column/.append style={column sep=6pt},
  },
]
""" + "\n".join(fig5_panels) + r"""
\end{groupplot}
\node[anchor=north] at ($(g c2r1.south)-(0,0.85cm)$) {\pgfplotslegendfromname{fig5legend}};
\end{tikzpicture}
\end{document}
"""

with open(os.path.join(BUILD_DIR, "fig5_invalid_goodput.tex"), "w") as f:
    f.write(fig5_tex)

env = os.environ.copy()
env["PATH"] = "/Library/TeX/texbin:/opt/homebrew/bin:/usr/local/bin:" + env.get("PATH", "")

for name in ("fig4_verification_latency", "fig5_invalid_goodput"):
    for _ in range(2):
        res = subprocess.run(
            ["pdflatex", "-interaction=nonstopmode", f"{name}.tex"],
            cwd=BUILD_DIR, env=env, capture_output=True, text=True
        )
    if res.returncode != 0:
        print(f"ERROR compiling {name}:\n", res.stdout[-1500:], res.stderr[-500:])
        raise SystemExit(1)
    src = os.path.join(BUILD_DIR, f"{name}.pdf")
    dst = os.path.join(OUT_FIGS, f"{name}.pdf")
    shutil.copy2(src, dst)
    print(f"Generated {dst} ({os.path.getsize(dst)} bytes)")
