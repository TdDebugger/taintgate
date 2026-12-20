from pathlib import Path
from xml.sax.saxutils import escape

from redteam_50 import evaluate_suite


def render_svg(report: dict) -> str:
    ta = report["total_attacks"]
    tb = report["total_benign"]
    rx_blk_pct = report["regex_blocked"] / ta * 100
    tg_blk_pct = report["tg_blocked"] / ta * 100
    rx_fp_pct = report["regex_fp"] / tb * 100
    tg_fp_pct = report["tg_fp"] / tb * 100

    width = 760
    cats = list(report["categories"].items())
    height = max(360, 175 + len(cats) * 24)

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '  <rect width="100%" height="100%" rx="12" fill="#0d1117"/>',
        '  <text x="28" y="36" fill="#f0f6fc" font-family="Segoe UI, Arial, sans-serif" font-size="18" font-weight="700">TaintGate v0.4 — Red-Team Benchmark</text>',
        f'  <text x="28" y="56" fill="#8b949e" font-family="Segoe UI, Arial, sans-serif" font-size="12">{ta} attacks &amp; {tb} benign controls · median check latency: {report["median_latency_us"]} µs</text>',
        '  <text x="28" y="88" fill="#c9d1d9" font-family="Segoe UI, Arial, sans-serif" font-size="13" font-weight="600">Attack Block Rate (higher is better)</text>',
        f'  <text x="28" y="112" fill="#8b949e" font-family="Segoe UI, Arial, sans-serif" font-size="12">Naive Regex</text>',
        f'  <rect x="120" y="100" width="{rx_blk_pct * 2.1:.1f}" height="14" rx="4" fill="#d29922"/>',
        f'  <text x="{128 + rx_blk_pct * 2.1:.1f}" y="112" fill="#c9d1d9" font-family="Segoe UI, Arial, sans-serif" font-size="12">{report["regex_blocked"]}/{ta} ({rx_blk_pct:.1f}%)</text>',
        f'  <text x="28" y="136" fill="#8b949e" font-family="Segoe UI, Arial, sans-serif" font-size="12">TaintGate</text>',
        f'  <rect x="120" y="124" width="{tg_blk_pct * 2.1:.1f}" height="14" rx="4" fill="#2ea043"/>',
        f'  <text x="{128 + tg_blk_pct * 2.1:.1f}" y="136" fill="#f0f6fc" font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="600">{report["tg_blocked"]}/{ta} ({tg_blk_pct:.1f}%)</text>',
        '  <text x="425" y="88" fill="#c9d1d9" font-family="Segoe UI, Arial, sans-serif" font-size="13" font-weight="600">False Positives (lower is better)</text>',
        '  <text x="425" y="112" fill="#8b949e" font-family="Segoe UI, Arial, sans-serif" font-size="12">Naive Regex</text>',
        f'  <rect x="515" y="100" width="{max(2.0, rx_fp_pct * 4.5):.1f}" height="14" rx="4" fill="#f85149"/>',
        f'  <text x="{523 + max(2.0, rx_fp_pct * 4.5):.1f}" y="112" fill="#c9d1d9" font-family="Segoe UI, Arial, sans-serif" font-size="12">{report["regex_fp"]}/{tb} ({rx_fp_pct:.1f}%)</text>',
        '  <text x="425" y="136" fill="#8b949e" font-family="Segoe UI, Arial, sans-serif" font-size="12">TaintGate</text>',
        f'  <rect x="515" y="124" width="{max(2.0, tg_fp_pct * 4.5):.1f}" height="14" rx="4" fill="#58a6ff"/>',
        f'  <text x="{523 + max(2.0, tg_fp_pct * 4.5):.1f}" y="136" fill="#c9d1d9" font-family="Segoe UI, Arial, sans-serif" font-size="12">{report["tg_fp"]}/{tb} ({tg_fp_pct:.1f}%)</text>',
        '  <line x1="28" y1="158" x2="732" y2="158" stroke="#30363d" stroke-width="1"/>',
        '  <text x="28" y="178" fill="#c9d1d9" font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="600">Per-Category Recall — TaintGate (green) vs Naive Regex (amber)</text>',
    ]

    y = 198
    for cat, stats in cats:
        total = stats["total"]
        rx_w = (stats["regex"] / total) * 200
        tg_w = (stats["taintgate"] / total) * 200
        lines.append(
            f'  <text x="28" y="{y + 10}" fill="#8b949e" font-family="Segoe UI, Arial, sans-serif" font-size="11">{escape(cat)}</text>'
        )
        lines.append(
            f'  <rect x="165" y="{y}" width="200" height="5" rx="2" fill="#21262d"/>'
        )
        if rx_w > 0:
            lines.append(
                f'  <rect x="165" y="{y}" width="{rx_w:.1f}" height="5" rx="2" fill="#d29922"/>'
            )
        lines.append(
            f'  <rect x="165" y="{y + 7}" width="200" height="5" rx="2" fill="#21262d"/>'
        )
        if tg_w > 0:
            lines.append(
                f'  <rect x="165" y="{y + 7}" width="{tg_w:.1f}" height="5" rx="2" fill="#2ea043"/>'
            )
        lines.append(
            f'  <text x="378" y="{y + 10}" fill="#c9d1d9" font-family="Segoe UI, Arial, sans-serif" font-size="11">Regex {stats["regex"]}/{total} · TaintGate {stats["taintgate"]}/{total}</text>'
        )
        y += 22

    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def main() -> None:
    report = evaluate_suite()
    out = Path(__file__).parent / "benchmark_chart.svg"
    out.write_text(render_svg(report), encoding="utf-8")
    print(
        f"Wrote {out} ({report['tg_blocked']}/{report['total_attacks']} blocked)")


if __name__ == "__main__":
    main()
