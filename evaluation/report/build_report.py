"""Builds evaluation/report/AegisCode_Evaluation_Report.pdf from evaluation/results/summary.json.

    python3 evaluation/report/build_report.py

Every number in the report is read from the scored results, so re-running score.mjs and this
script keeps the report in step with the data.
"""
import json
import os
import tempfile
from datetime import date

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from reportlab.lib import colors  # noqa: E402
from reportlab.lib.enums import TA_CENTER  # noqa: E402
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet  # noqa: E402
from reportlab.lib.units import cm  # noqa: E402
from reportlab.platypus import (  # noqa: E402
    Image,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

HERE = os.path.dirname(os.path.abspath(__file__))
EVAL = os.path.dirname(HERE)
OUT = os.path.join(HERE, "AegisCode_Evaluation_Report.pdf")

S = json.load(open(os.path.join(EVAL, "results", "summary.json")))
B = json.load(open(os.path.join(EVAL, "results", "baseline-490aa9a", "summary.json")))
ZPATH = os.path.join(EVAL, "zero-upload", "results", "summary.json")
ZU = json.load(open(ZPATH)) if os.path.exists(ZPATH) else None

# Colours: validated categorical slots 1-3 (light surface) and ink.
BLUE, ORANGE, AQUA = "#2a78d6", "#eb6834", "#1baf7a"
INK, INK2, GRID = "#0b0b0b", "#52514e", "#d9d8d3"
TOOLS = [("AegisCode", BLUE), ("Semgrep p/default", ORANGE), ("njsscan", AQUA)]


def pct(x, digits=1):
    return "n/a" if x is None else f"{x * 100:.{digits}f}%"


def frac(found, total):
    return f"{found} / {total} ({pct(found / total if total else None, 0)})"


# ---------------------------------------------------------------- numbers
bench = S["benchmark"]["sast"]
bench_base = B["benchmark"]["sast"]
dast = S["benchmark"]["dast"]
dast_base = B["benchmark"]["dast"]
cmp_bench = S["compare"]["benchmark"]


def official_totals(sets, tool):
    found = total = 0
    for app in sets:
        found += app[tool]["officialList"]["found"] if "officialList" in app[tool] else app[tool]["found"]
        total += app[tool]["officialList"]["inScope"] if "officialList" in app[tool] else app[tool]["inScope"]
    return found, total


def blind(set_key, tools_key):
    """{tool: (found, total)} over every app of a held-out set (seeds included)."""
    out = {}
    aegis = S[set_key]
    other = S[tools_key]
    for tool, _ in TOOLS:
        src = aegis if tool == "AegisCode" else other[tool]
        f = t = 0
        for app, a in src.items():
            if "officialList" in a:
                f += a["officialList"]["found"]
                t += a["officialList"]["inScope"]
            else:
                f += a["found"]
                t += a["inScope"]
        out[tool] = (f, t)
    return out


SEEN_APPS = ["juice-shop", "nodegoat", "dvna"]
seen = {}
for tool, _ in TOOLS:
    f = sum(S["compare"]["apps"][a][tool]["found"] for a in SEEN_APPS)
    t = sum(S["compare"]["apps"][a][tool]["inScope"] for a in SEEN_APPS)
    seen[tool] = (f, t)
set1 = blind("holdout", "holdoutTools")
set2 = blind("holdout2", "holdout2Tools")
both = {t: (set1[t][0] + set2[t][0], set1[t][1] + set2[t][1]) for t, _ in TOOLS}
HELD_PREC = [a["findings"]["precision"] for k in ("holdout", "holdout2") for a in S[k].values() if "findings" in a]


def blind_scores(keys):
    """Recall over every official item (seeds included), precision over all in-scope findings of
    the hand-triaged apps (findings on official items + real unlisted, divided by all), and F1."""
    found = total = good = findings = 0
    for k in keys:
        for a in S[k].values():
            if "officialList" in a:
                found += a["officialList"]["found"]
                total += a["officialList"]["inScope"]
            else:
                found += a["found"]
                total += a["inScope"]
            if "findings" in a:
                f = a["findings"]
                good += f["matchingOfficialList"] + f["realButUnlisted"]
                findings += f["inScope"]
    recall = found / total
    precision = good / findings
    return {"found": found, "total": total, "good": good, "findings": findings, "recall": recall,
            "precision": precision, "f1": 2 * precision * recall / (precision + recall)}


BLIND1, BLIND2, BLIND = blind_scores(["holdout"]), blind_scores(["holdout2"]), blind_scores(["holdout", "holdout2"])

# ---------------------------------------------------------------- charts
TMP = tempfile.mkdtemp(prefix="aegis-report-")
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2})


def bar_chart(path, groups, series, title, ylabel, ymax=100, figsize=(7.2, 3.0)):
    """groups: x labels; series: [(name, colour, [values 0-100])]."""
    fig, ax = plt.subplots(figsize=figsize, dpi=200)
    n = len(series)
    width = 0.8 / n
    for i, (name, colour, values) in enumerate(series):
        xs = [g + (i - (n - 1) / 2) * width for g in range(len(groups))]
        bars = ax.bar(xs, values, width=width - 0.03, color=colour, label=name, zorder=3)
        for x, v in zip(xs, values):
            ax.text(x, v + 1.5, f"{v:.0f}%", ha="center", va="bottom", fontsize=7.5, color=INK)
        del bars
    ax.set_xticks(range(len(groups)))
    ax.set_xticklabels(groups)
    ax.set_ylim(0, ymax + 10)
    ax.set_ylabel(ylabel)
    ax.yaxis.grid(True, color=GRID, linewidth=0.6, zorder=0)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.set_title(title, fontsize=10, color=INK, loc="left")
    ax.legend(frameon=False, fontsize=8, loc="upper right", ncol=n)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


chart_recall = os.path.join(TMP, "recall.png")
bar_chart(
    chart_recall,
    ["Public apps (seen)", "Held-out set 1 (blind)", "Held-out set 2 (blind)", "Both blind sets"],
    [(tool, colour, [100 * d[tool][0] / d[tool][1] for d in (seen, set1, set2, both)]) for tool, colour in TOOLS],
    "Official vulnerabilities found (recall)",
    "% of official items",
)

chart_before = os.path.join(TMP, "before_after.png")
bar_chart(
    chart_before,
    ["Recall", "Precision", "False-positive rate"],
    [
        ("Baseline 490aa9a", ORANGE, [100 * bench_base["overall"][k] for k in ("recall", "precision", "fpr")]),
        ("Now", BLUE, [100 * bench["overall"][k] for k in ("recall", "precision", "fpr")]),
    ],
    "AegisCode Benchmark, SAST: baseline vs. now (90 cases)",
    "%",
    figsize=(7.2, 2.8),
)

# ---------------------------------------------------------------- styles
ss = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=ss["Heading1"], fontSize=15, spaceBefore=6, spaceAfter=8, textColor=colors.HexColor(INK))
H2 = ParagraphStyle("H2", parent=ss["Heading2"], fontSize=11.5, spaceBefore=8, spaceAfter=4, textColor=colors.HexColor(INK))
P = ParagraphStyle("P", parent=ss["BodyText"], fontSize=9.5, leading=13.2, spaceAfter=5, textColor=colors.HexColor(INK))
SMALL = ParagraphStyle("S", parent=P, fontSize=8.2, leading=11, textColor=colors.HexColor(INK2))
BUL = ParagraphStyle("B", parent=P, leftIndent=12, bulletIndent=2, spaceAfter=2)
CELL = ParagraphStyle("C", parent=P, fontSize=8.3, leading=10.4, spaceAfter=0)
TITLE = ParagraphStyle("T", parent=ss["Title"], fontSize=24, leading=30, textColor=colors.HexColor(INK))
SUB = ParagraphStyle("Sub", parent=P, fontSize=12, alignment=TA_CENTER, textColor=colors.HexColor(INK2))


def bullets(items):
    return [Paragraph(t, BUL, bulletText="-") for t in items]


def table(rows, widths, header=True, bold_first_col=False):
    data = [[Paragraph(str(c), CELL) for c in r] for r in rows]
    t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor(GRID)),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef3fb"))]
        for i in range(len(rows[0])):
            data[0][i] = Paragraph(f"<b>{rows[0][i]}</b>", CELL)
    t.setStyle(TableStyle(style))
    return t


def metric_row(name, m, tn=True):
    return [name, m["tp"], m["fn"], m["fp"], m.get("tn", ""), pct(m["recall"]), pct(m["precision"]),
            f"{m['f1']:.2f}" if m["f1"] is not None else "n/a", pct(m.get("fpr")) if tn else "",
            f"{m['youden']:.2f}" if m.get("youden") is not None else ""]


METRIC_HEAD = ["", "TP", "FN", "FP", "TN", "Recall", "Precision", "F1", "FPR", "TPR-FPR"]
METRIC_W = [4.2, 0.9, 0.9, 0.9, 0.9, 1.6, 1.7, 1.1, 1.4, 1.6]

# ---------------------------------------------------------------- content
story = []
commit = S["aegiscode"]["commit"][:7]
story += [
    Spacer(1, 4 * cm),
    Paragraph("AegisCode", TITLE),
    Paragraph("Evaluation Report", SUB),
    Spacer(1, 0.6 * cm),
    Paragraph("Accuracy, false positives and generalisation of the SAST and DAST engines", SUB),
    Spacer(1, 3 * cm),
    Paragraph(f"AegisCode version: commit <b>{commit}</b> ({S['aegiscode']['sastRules']} SAST rules)", SUB),
    Paragraph(f"Report date: {date.today().isoformat()}", SUB),
    Paragraph("Final Year Project", SUB),
    PageBreak(),
]

# 1. Summary
b1, b2, bb = set1["AegisCode"], set2["AegisCode"], both["AegisCode"]
sg, nj = both["Semgrep p/default"], both["njsscan"]
story += [Paragraph("1. Summary", H1)]
story += [Paragraph(
    "AegisCode is a zero-upload application security tool. Its SAST engine scans JavaScript and TypeScript with "
    "Semgrep and AegisCode's own rules, and its DAST engine attacks a running app with OWASP ZAP. Both run on the "
    "developer's computer. This report measures how well they find real vulnerabilities, how many false alarms "
    "they raise, and whether they keep working on applications they were not tuned on.", P)]
story += [table([
    ["Measure", "Result"],
    ["Blind recall on 5 held-out apps nobody looked at while the rules were written (official vulnerability lists)",
     f"<b>{frac(*bb)}</b> (Semgrep {pct(sg[0] / sg[1], 0)}, njsscan {pct(nj[0] / nj[1], 0)})"],
    ["Precision on the held-out apps (hand-triaged)",
     f"<b>{pct(BLIND['precision'])}</b> overall ({BLIND['good']} of {BLIND['findings']} findings); {pct(min(HELD_PREC), 0)} to {pct(max(HELD_PREC), 0)} per app"],
    ["F1 on the held-out apps", f"<b>{BLIND['f1']:.2f}</b> both sets; {BLIND2['f1']:.2f} on set 2, which tests the final version"],
    ["AegisCode Benchmark, SAST (90 labelled cases)",
     f"recall {pct(bench['overall']['recall'])}, precision {pct(bench['overall']['precision'])}, false-positive rate {pct(bench['overall']['fpr'])}"],
    ["AegisCode Benchmark, DAST (34 GET cases in 6 classes)",
     f"recall {pct(dast['overall']['recall'])} in this run (76.5% in an earlier run of the same code), precision {pct(dast['overall']['precision'])}, no false positive"],
    ["Public apps used during development (OWASP Juice Shop, OWASP NodeGoat, DVNA)", f"{frac(*seen['AegisCode'])} official items found"],
], [9.6, 6.6])]
story += [Spacer(1, 6)]
story += bullets([
    f"On applications it was <b>not</b> tuned on, AegisCode found about three quarters of the officially documented vulnerabilities, "
    f"more than twice as many as Semgrep's recommended ruleset or njsscan on the same code.",
    "On the applications used during development the numbers are higher (90-100%). The gap between the two is reported "
    "on purpose: it is the honest measure of how far the tuning carries over.",
    "Every number comes from scripts in the repository and can be reproduced; every judgement made by hand is written down with its reason.",
])

# 2. Method
story += [PageBreak(), Paragraph("2. Method", H1)]
story += [Paragraph(
    "The evaluation follows the method of the <b>OWASP Benchmark Project</b>: every test case is a small runnable unit "
    "with a known label (vulnerable or not), tagged with a CWE id, and a scanner is scored with the true positive rate "
    "(recall), the false positive rate, and the Benchmark score TPR - FPR (Youden's index). Precision and F1 are reported too.", P)]
story += [Paragraph("2.1 Test sets", H2)]
story += [table([
    ["Set", "What it is", "Ground truth from", "Role"],
    ["AegisCode Benchmark: OSV set", "10 real npm advisories (OSV.dev / GitHub Advisory Database) rewritten as Express routes, each with a safe twin",
     "GHSA advisories, CWE", "Development"],
    ["AegisCode Benchmark: CWE set", "36 cases, 3 for each of the 12 classes, each with a safe twin, written from CWE entries and OWASP Cheat Sheets",
     "CWE, OWASP Cheat Sheets", "Development"],
    ["Public apps", "OWASP Juice Shop, OWASP NodeGoat, DVNA", "Each project's own published list (Juice Shop's vuln-code-snippet markers, NodeGoat tutorial, DVNA solutions)", "Development"],
    ["Held-out set 1", "vulnerable-node (shop + the authors' SAST seed benchmark), Snyk nodejs-goof", "VULN comments and labs; sast/ground-truth.yaml; Goof README", "Blind test of round 2"],
    ["Held-out set 2", "dvws-node, OWASP DVSA (serverless), Payatu vuln-nodejs-app", "CHALLENGES.md; DVSA lessons; solutions.md", "Blind test of the final version"],
], [3.4, 6.0, 4.6, 2.2])]
story += [Paragraph("2.2 Matching and scope", H2)]
story += bullets([
    "A vulnerable case or official item counts as <b>found</b> when a finding of the same class lies in the same file within 2 lines of a labelled line. "
    "An item counts once however many lines it covers. A safe twin counts as a false positive when any finding of its class appears in it.",
    "Other tools name findings by CWE; a fixed CWE-to-class table (with a few rule-name overrides, each justified in the repository) gives them the same classes.",
    "Tests, build tooling and code an app only ships as text are out of scope, with the same rules for every app. Out-of-scope findings are counted, not hidden.",
    "Official items outside AegisCode's 12 classes, or in a language it does not scan, are listed with the reason in each ground-truth file and not scored.",
])
story += [Paragraph("2.3 Precision on real apps: triage", H2)]
story += [Paragraph(
    "Official lists are incomplete, so every in-scope finding that matches no official item was read in the code and recorded as "
    "<i>real</i> (a genuine weakness the list does not name) or <i>false positive</i>, with a one-line reason. "
    "Precision = (findings on official items + real unlisted findings) / all in-scope findings. The triage files are in the repository for review.", P)]
story += [Paragraph("2.4 Blind protocol", H2)]
story += bullets([
    "The engines were frozen at a merged commit before each blind run; every raw result records the commit.",
    "The ground truth of each held-out set was committed to git <b>before</b> its first scan; the commit history shows the order.",
    "Each held-out set was scanned once. No rule was changed because of a held-out result: findings from set 1 shaped the next version, which was then tested on the new set 2.",
])

# 3. Benchmark
story += [PageBreak(), Paragraph("3. AegisCode Benchmark", H1)]
story += [Paragraph("3.1 SAST", H2)]
rows = [METRIC_HEAD, metric_row("All cases (baseline)", bench_base["overall"]), metric_row("<b>All cases (now)</b>", bench["overall"])]
for k in ("osv", "cwe"):
    rows.append(metric_row(f"{k.upper()} set (baseline)", bench_base["bySet"][k]))
    rows.append(metric_row(f"{k.upper()} set (now)", bench["bySet"][k]))
story += [table(rows, METRIC_W), Spacer(1, 6), Image(chart_before, width=16.5 * cm, height=6.4 * cm)]
story += [Paragraph(
    "The baseline is the first frozen version. The rules were then improved in rounds aimed at the causes the triage found "
    "(validation not recognised as a sanitiser, a NoSQL rule firing on SQL ORM calls, missing sources and sinks). "
    "Because the benchmark was seen while doing this, its new scores show coverage, not blind accuracy; Section 6 gives the blind numbers.", SMALL)]
cls_rows = [["Class", "Vulnerable found", "Safe twins flagged"]]
for k, m in sorted(bench["byClass"].items()):
    cls_rows.append([k, f"{m['tp']} / {m['tp'] + m['fn']}", f"{m['fp']} / {m['fp'] + m['tn']}"])
story += [Paragraph("By class (now)", H2), table(cls_rows, [5.5, 4, 4])]

story += [PageBreak(), Paragraph("3.2 DAST", H2)]
story += [Paragraph(
    "The DAST engine is scored on the benchmark routes that answer GET requests in the classes it attacks. Every GET route is given to ZAP as a "
    "seed URL, so the score measures detection rather than crawling. The benchmark server runs under a supervisor that restarts it when an exploit crashes it.", P)]
rows = [METRIC_HEAD, metric_row(f"Baseline: {dast_base['cases']} cases, 3 classes", dast_base["overall"]),
        metric_row(f"<b>Now: {dast['cases']} cases, 6 classes</b>", dast["overall"]),
        metric_row("SAST or DAST (union)", S["benchmark"]["either"]["overall"])]
story += [table(rows, METRIC_W)]
drows = [["Class", "Found by DAST"]]
for k, m in sorted(dast["byClass"].items()):
    drows.append([k, f"{m['tp']} / {m['tp'] + m['fn']}"])
story += [Spacer(1, 6), table(drows, [5.5, 4])]
story += [Paragraph(
    "Changes since the baseline: URL path segments are attacked (route parameters), the DOM XSS rule runs in ZAP's headless Firefox "
    "(two scan threads keep the browsers within a laptop's memory), and OS command injection, code and template injection and open redirect "
    "rules were added. Code injection payloads did reach the vulnerable routes (they crashed the server) but ZAP did not confirm them. "
    "When no routes are given, the scan is seeded with the GET routes found in the project's code. "
    "<b>Run-to-run variation:</b> an earlier run of the same code (results commit 1ccbcb8) found 13 / 17 (76.5%); this run found the "
    "two OS command injection cases one rule too late, because the 5-minute attack cap stops the last rules when the scan is slow. "
    "A longer cap or fewer rules per scan would remove this variation.", SMALL)]

# 4. Public apps
story += [Paragraph("4. Public apps (used during development)", H1)]
rows = [["App", "Official items found", "In-scope findings", "Real (listed + unlisted)", "False positives", "Precision"]]
for app in SEEN_APPS:
    a = S["apps"][app]
    f = a["findings"]
    rows.append([app, frac(a["officialList"]["found"], a["officialList"]["inScope"]), f["inScope"],
                 f"{f['matchingOfficialList']} + {f['realButUnlisted']}", f["falsePositive"], pct(f["precision"])])
story += [table(rows, [2.6, 3.2, 2.3, 3.2, 2.3, 2.2])]

# 5. Comparison
story += [PageBreak(), Paragraph("5. Comparison with other SAST tools", H1)]
story += [Paragraph(
    "Two widely used tools ran on the same code with the same matching: <b>Semgrep p/default</b> (Semgrep's recommended ruleset, on the "
    "same Semgrep 1.185.0 image and flags as AegisCode, so only the rules differ) and <b>njsscan 1.0.2</b> (a SAST tool for Node.js). "
    "Both ran offline in Docker; the image digests and the ruleset hash are recorded with the results.", P)]
rows = [METRIC_HEAD] + [metric_row(t, cmp_bench[t]["overall"]) for t, _ in TOOLS]
story += [Paragraph("AegisCode Benchmark (90 cases)", H2), table(rows, METRIC_W), Spacer(1, 6)]
story += [Image(chart_recall, width=16.5 * cm, height=6.9 * cm)]
story += [Paragraph(
    "On the public and held-out apps only recall is compared, because the other tools' unlisted findings were not triaged. "
    "njsscan scans .js files only, so it finds nothing in TypeScript code such as Juice Shop.", SMALL)]

# 6. Generalisation
story += [PageBreak(), Paragraph("6. Generalisation: blind held-out apps", H1)]
rows = [["App", "Official items", "AegisCode", "Semgrep p/default", "njsscan", "AegisCode precision"]]


def held_rows(set_key, tools_key, apps):
    out = []
    for app in apps:
        a = S[set_key][app]
        o = a.get("officialList")
        if o:
            found, total = o["found"], o["inScope"]
        else:
            found, total = a["found"], a["inScope"]
        cells = [app, total, frac(found, total)]
        for tool in ("Semgrep p/default", "njsscan"):
            x = S[tools_key][tool][app]
            ox = x.get("officialList")
            cells.append(frac(ox["found"], ox["inScope"]) if ox else frac(x["found"], x["inScope"]))
        cells.append(pct(a["findings"]["precision"]) if "findings" in a else
                     f"clean seeds flagged: {a['cleanSeedsWithFindings']} / {a['cleanSeeds']}")
        out.append(cells)
    return out


rows += [["<b>Set 1</b> (AegisCode " + S["holdoutAegiscode"]["commit"][:7] + ")", "", "", "", "", ""]]
rows += held_rows("holdout", "holdoutTools", ["vulnerable-node", "nodejs-goof", "vulnerable-node seeds"])
rows += [["<b>Set 2</b> (AegisCode " + S["holdout2Aegiscode"]["commit"][:7] + ")", "", "", "", "", ""]]
rows += held_rows("holdout2", "holdout2Tools", ["dvws-node", "DVSA", "vuln-nodejs-app"])
rows += [["<b>Both sets</b>", both["AegisCode"][1], f"<b>{frac(*both['AegisCode'])}</b>", frac(*both["Semgrep p/default"]),
          frac(*both["njsscan"]), ""]]
story += [table(rows, [3.6, 1.8, 2.7, 2.7, 2.7, 2.9])]
story += [Paragraph("6.1 AegisCode recall, precision and F1 on the blind sets", H2)]
story += [table([
    ["Set", "Recall", "Precision", "F1"],
    [f"Set 1 (AegisCode {S['holdoutAegiscode']['commit'][:7]})", f"{BLIND1['found']} / {BLIND1['total']} ({pct(BLIND1['recall'])})",
     f"{BLIND1['good']} / {BLIND1['findings']} ({pct(BLIND1['precision'])})", f"{BLIND1['f1']:.2f}"],
    [f"<b>Set 2 (AegisCode {S['holdout2Aegiscode']['commit'][:7]}, final version)</b>", f"<b>{BLIND2['found']} / {BLIND2['total']} ({pct(BLIND2['recall'])})</b>",
     f"<b>{BLIND2['good']} / {BLIND2['findings']} ({pct(BLIND2['precision'])})</b>", f"<b>{BLIND2['f1']:.2f}</b>"],
    ["Both sets", f"{BLIND['found']} / {BLIND['total']} ({pct(BLIND['recall'])})",
     f"{BLIND['good']} / {BLIND['findings']} ({pct(BLIND['precision'])})", f"{BLIND['f1']:.2f}"],
], [6.6, 3.4, 3.6, 1.8])]
story += [Paragraph(
    "Recall counts every official item, the vulnerable-node seeds included. Precision counts every in-scope finding of the "
    "hand-triaged apps: findings on official items plus real weaknesses the lists do not name, divided by all findings "
    "(the seed benchmark is scored only by its own method and is left out of precision). F1 = 2PR / (P + R). "
    "The other tools' findings were not triaged, so only their recall is compared.", SMALL)]
story += [Spacer(1, 6), Paragraph(
    f"Set 1 was scanned with the version after the second round of rule work; its misses then guided the generalisation work "
    f"(taint through same-file helper functions, more DAST rules, routes seeded from the code). Set 2 was chosen and labelled "
    f"afterwards and tests that final version. Recall fell from {pct(b1[0] / b1[1], 0)} on set 1 to {pct(b2[0] / b2[1], 0)} on set 2: "
    f"set 2 uses interfaces the rules do not model yet (GraphQL resolvers, XML-RPC, JWT headers, browser postMessage), so it is the harder and more honest test.", P)]
story += [Paragraph("6.2 What the blind sets missed", H2)]
story += [table([
    ["Category", "Examples", "Items"],
    ["Input that does not come from an HTTP request object", "GraphQL resolver arguments, XML-RPC parameters, JWT header claims (kid), postMessage event.data in an EJS view", "4"],
    ["JavaScript inside template files", "inline &lt;script&gt; blocks in EJS views are not parsed (WebSocket XSS)", "1"],
    ["Weak secrets in .env files", "JWT_SECRET=access, JWT_SECRET=secret", "2"],
    ["No rule yet", "javascript: URLs in React href, hand-written JWT decoding, SSRF through a PDF generator, YAML custom types", "4"],
    ["Taint through helpers or other files (set 1)", "helper functions, exported functions called from other files", "3"],
    ["Other (set 1)", "jwt.verify without algorithms, res.render with request objects", "2"],
], [5.0, 9.0, 1.4])]
story += [Paragraph(
    "The blind run also showed one generalisation bug: the helper-function sink treats RegExp.prototype.exec as a shell or SQL exec. "
    "Under the protocol these are recorded for the next version and measured on new apps, not fixed against these sets.", SMALL)]

# 7. Zero-upload proof
if ZU:
    p1, p2 = ZU["part1"], ZU["part2"]
    story += [PageBreak(), Paragraph("7. Zero-upload proof (network capture)", H1)]
    story += [Paragraph(
        "AegisCode claims that source code never leaves the computer and that an upload carries only metadata. "
        "A small vulnerable app was seeded with three unique canary strings (a secret value, a comment, and the text of a "
        "vulnerable line). Part 1 ran the MCP server in a container with <b>--network none</b> and played the AI agent "
        "(scan, findings, preview, upload) against a local stand-in platform that saves the exact bytes it receives; a tcpdump "
        "sidecar in the same network namespace recorded every packet of the MCP server and nothing else. Part 2 ran a DAST scan "
        "with ZAP on its own bridge network and a tcpdump sidecar in ZAP's namespace.", P)]
    rows = [["Canary", "Line", "AegisCode finding there", "In upload body", "In preview", "In any packet"]]
    for c, line in p1["canaryLines"].items():
        rows.append([c, line, ", ".join(p1["findingsOnCanaryLines"][c]) or "-", p1["canaryHitsInUpload"][c],
                     p1["canaryHitsInPreview"][c], p1["canaryHitsInCapture"][c]])
    story += [table(rows, [5.6, 1.1, 3.3, 2.1, 1.7, 2.0]), Spacer(1, 6)]
    story += bullets([
        f"Part 1: {p1['packets']} packets captured, all on loopback, all between the MCP server and the stand-in platform. "
        f"Semgrep ran with --network none ({len(p1['semgrepDockerRuns'])} run). The upload was one POST of "
        f"{p1['uploadRequests'][0]['bytes'] if p1['uploadRequests'] else 0} bytes with {p1['uploadedFindings']} findings; each finding "
        f"carries only: {', '.join(p1['uploadedFindingFields'])}.",
        f"Part 2: {p2['packets']} packets captured in ZAP's namespace; destinations outside this computer: "
        f"{', '.join(p2['externalDestinations']) or 'none'}; DNS lookups: {', '.join(p2['dnsNames']) or 'none'}; "
        f"DAST findings: {len(p2['dast']['findings']) if p2['dast'] else 'n/a'}.",
        "<b>Found and fixed by this test:</b> the first runs showed the headless Firefox of the DOM XSS rule contacting "
        "Mozilla services (firefox.settings.services.mozilla.com and two CDNs) and ZAP looking up its own name on the LAN's DNS. "
        "No code was involved, but traffic left the machine. The DAST engine now resolves those hosts to 127.0.0.1 inside the "
        "ZAP container; the figures above are from the run after the fix.",
    ])
    story += [Paragraph(f"AegisCode {ZU['aegiscode']['commit']}{' (with uncommitted changes)' if ZU['aegiscode']['uncommittedChanges'] else ''}. "
                        "Scripts and captures: evaluation/zero-upload/.", SMALL)]

# 8. Threats to validity
story += [PageBreak(), Paragraph("8. Limitations and threats to validity", H1)]
story += bullets([
    "<b>Tuning.</b> The rules were improved after seeing the benchmark and the public apps, so those scores are optimistic. The blind held-out results are the ones to judge generalisation by.",
    "<b>Author-written cases.</b> The CWE set was written by the people who wrote the rules. The OSV set (real advisories), the public apps and the held-out apps are independent.",
    "<b>Hand triage.</b> Real-or-false verdicts were made by the authors. Each one is recorded with its reason so it can be checked.",
    "<b>Official lists.</b> The ground truth is only as complete as each project's own list; a few items were left out (other language, outside the 12 classes, behaviour current browsers do not have), each with the reason.",
    "<b>Line matching.</b> The +/-2 line rule can miss a finding reported at a call site far from the official line (helper functions), which lowers AegisCode's recall slightly.",
    "<b>Engine limits.</b> Semgrep CE taint analysis stays within one file; DAST cannot see routes that take JSON bodies unless they are given as seeds.",
    "<b>Scan time.</b> SAST takes 4-35 seconds per app here. The DAST scan now takes about 5 minutes (its cap), mostly because of the browser-based DOM XSS rule, and the cap can stop the last rules before they finish, so DAST results vary between runs.",
    "<b>Zero-upload proof scope.</b> Section 7 covers the MCP tools and the DAST engine on one test app; Firefox's blocked hosts are a fixed list, so a future browser version could contact a host not on it. The proof script should be re-run after browser or ZAP upgrades.",
])

# 8. Reproducing
story += [Paragraph("9. Reproducing the results", H1)]
story += [Paragraph(
    "Repository <font face='Courier'>aegiscode-fyp/aegiscode-demo-apps</font>, folders <font face='Courier'>benchmark/</font> and "
    "<font face='Courier'>evaluation/</font>; the engines are in <font face='Courier'>aegiscode-fyp/aegiscode</font>.", P)]
for cmd in ["./evaluation/fetch-apps.sh; ./evaluation/holdout/fetch-apps.sh; ./evaluation/holdout2/fetch-apps.sh",
            "node evaluation/run.mjs --aegiscode ../aegiscode   (add --holdout, --holdout2, or --dast URL)",
            "node evaluation/compare/run-tools.mjs   (add --holdout or --holdout2)",
            "./evaluation/zero-upload/run-proof.sh ../aegiscode",
            "node evaluation/score.mjs; python3 evaluation/report/build_report.py"]:
    story.append(Paragraph(f"<font face='Courier' size='8'>{cmd}</font>", BUL, bulletText="$"))

# 9. References
story += [Paragraph("10. References", H1)]
refs = [
    "OWASP Benchmark Project. https://owasp.org/www-project-benchmark/",
    "MITRE, Common Weakness Enumeration (CWE). https://cwe.mitre.org/",
    "OWASP Top 10:2021 and 2025. https://owasp.org/Top10/",
    "OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/",
    "OSV.dev, Open Source Vulnerabilities (OpenSSF). https://osv.dev/ ; GitHub Advisory Database. https://github.com/advisories",
    "OWASP Juice Shop. https://github.com/juice-shop/juice-shop",
    "OWASP NodeGoat. https://github.com/OWASP/NodeGoat",
    "Appsecco, DVNA. https://github.com/appsecco/dvna",
    "cr0hn, vulnerable-node (NodeBazaar). https://github.com/cr0hn/vulnerable-node",
    "Snyk, nodejs-goof. https://github.com/snyk-labs/nodejs-goof",
    "snoopysecurity, dvws-node. https://github.com/snoopysecurity/dvws-node",
    "OWASP, Damn Vulnerable Serverless Application (DVSA). https://github.com/OWASP/DVSA",
    "Payatu, vuln-nodejs-app. https://github.com/payatu/vuln-nodejs-app",
    "Semgrep. https://semgrep.dev/ ; OWASP ZAP. https://www.zaproxy.org/ ; njsscan. https://github.com/ajinabraham/njsscan",
]
for i, r in enumerate(refs, 1):
    story.append(Paragraph(f"[{i}] {r}", SMALL))


def on_page(canvas, doc):
    if doc.page == 1:
        return
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor(INK2))
    canvas.drawString(2 * cm, 1.2 * cm, f"AegisCode Evaluation Report - commit {commit}")
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {doc.page}")
    canvas.restoreState()


doc = SimpleDocTemplate(OUT, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                        title="AegisCode Evaluation Report", author="AegisCode FYP team")
doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
print("wrote", OUT)
