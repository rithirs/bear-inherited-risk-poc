"""CLI entrypoint for bear-inherited-risk-poc."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from src.analyzer import AnalysisConfig, AnalysisResult, SupplyChainAnalyzer, render_markdown_report

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SBOM_PATH = REPO_ROOT / "data" / "sample_sboms.json"
DEFAULT_SCORECARD_PATH = REPO_ROOT / "data" / "sample_scorecards.json"
DEFAULT_OSV_PATH = REPO_ROOT / "data" / "sample_osv.json"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        prog="bear-inherited-risk-poc",
        description="Analyze inherited open-source supply chain risk across SBOM dependency trees.",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=3,
        help="Maximum dependency traversal depth from top-level projects (default: 3).",
    )
    parser.add_argument(
        "--min-healthy-score",
        type=float,
        default=7.5,
        help="Minimum Scorecard aggregate score for a top-level project to count as healthy (default: 7.5).",
    )
    parser.add_argument(
        "--weak-dep-threshold",
        type=float,
        default=5.0,
        help="Scorecard threshold below which a transitive dependency or check is considered weak (default: 5.0).",
    )
    parser.add_argument(
        "--sensitivity-mode",
        choices=("strict", "neutral"),
        default="neutral",
        help=(
            "How missing Scorecard data affects inherited risk: strict flags unscored "
            "dependencies; neutral marks them unscored without affecting the average (default: neutral)."
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("report.md"),
        help="Output path for the generated Markdown report (default: report.md).",
    )
    parser.add_argument(
        "--sbom",
        type=Path,
        default=DEFAULT_SBOM_PATH,
        help="Path to sample SBOM JSON file.",
    )
    parser.add_argument(
        "--scorecards",
        type=Path,
        default=DEFAULT_SCORECARD_PATH,
        help="Path to sample Scorecards JSON file.",
    )
    parser.add_argument(
        "--osv",
        type=Path,
        default=DEFAULT_OSV_PATH,
        help="Path to sample OSV JSON file.",
    )
    return parser.parse_args(argv)


def format_terminal_summary(result: AnalysisResult, output_path: Path) -> str:
    """Format a concise terminal summary answering (a), (b), and (c)."""
    cfg = result.config
    lines: list[str] = [
        "BEAR Inherited Risk POC — Analysis Summary",
        "========================================",
        f"Max depth: {cfg.max_depth} | Healthy top-level: >= {cfg.min_healthy_score:.1f} | "
        f"Weak dep: < {cfg.weak_dep_threshold:.1f} | Sensitivity: {cfg.sensitivity_mode}",
        "Average inherited risk score: "
        f"{f'{result.average_inherited_risk_score:.1f}' if result.average_inherited_risk_score is not None else 'N/A'}",
        "",
        "(a) Common Failing Scorecard Checks by Ecosystem",
    ]

    for eco, checks in result.failing_checks_by_ecosystem.items():
        if checks:
            formatted = ", ".join(f"{name} ({cnt}/{tot})" for name, cnt, tot in checks)
        else:
            formatted = "none"
        lines.append(f"  - {eco}: {formatted}")

    lines.extend(["", "(b) Well-Scored Projects Inheriting Transitive Risk"])
    if not result.inherited_risk_findings:
        lines.append("  - None found at current thresholds/depth.")
    else:
        for f in result.inherited_risk_findings:
            score_label = (
                (
                    "UNSCORED (strict)"
                    if cfg.sensitivity_mode == "strict"
                    else "UNSCORED"
                )
                if f.scorecard_missing or f.transitive_score is None
                else f"{f.transitive_score:.1f}"
            )
            osv_label = f", OSV: {', '.join(f.osv_ids)}" if f.osv_ids else ""
            lines.append(
                f"  - {f.top_level_id} (score {f.top_level_score:.1f}) -> "
                f"{f.transitive_id} (depth {f.depth}, score {score_label}{osv_label})"
            )

    lines.extend(["", "(c) Shared Weak Packages Across Multiple Projects"])
    if not result.shared_weak_packages:
        lines.append("  - None found across multiple top-level projects.")
    else:
        for pkg in result.shared_weak_packages:
            score_label = (
                (
                    "UNSCORED (strict)"
                    if cfg.sensitivity_mode == "strict"
                    else "UNSCORED"
                )
                if pkg.scorecard_missing or pkg.aggregate_score is None
                else f"{pkg.aggregate_score:.1f}"
            )
            osv_label = f", OSV: {', '.join(pkg.osv_ids)}" if pkg.osv_ids else ""
            lines.append(
                f"  - {pkg.package_id}: affects {pkg.project_count} projects "
                f"(score {score_label}{osv_label})"
            )

    lines.extend(["", f"Report written to: {output_path}"])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Run CLI analysis and write Markdown report."""
    args = parse_args(argv)
    if args.max_depth < 0:
        print("Error: --max-depth must be >= 0", file=sys.stderr)
        return 2

    config = AnalysisConfig(
        max_depth=args.max_depth,
        min_healthy_score=args.min_healthy_score,
        weak_dep_threshold=args.weak_dep_threshold,
        sensitivity_mode=args.sensitivity_mode,
    )
    analyzer = SupplyChainAnalyzer.from_json_files(
        sbom_path=args.sbom,
        scorecard_path=args.scorecards,
        osv_path=args.osv,
        config=config,
    )
    result = analyzer.analyze()

    report_markdown = render_markdown_report(result)
    args.output.write_text(report_markdown, encoding="utf-8")

    print(format_terminal_summary(result, args.output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())