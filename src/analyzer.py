"""Core supply chain risk analyzer for SBOM, Scorecard, and OSV inputs."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Literal


SCORECARD_CHECKS: tuple[str, ...] = (
    "Maintained",
    "Code-Review",
    "Vulnerabilities",
    "Pinned-Dependencies",
    "Token-Permissions",
)


@dataclass(frozen=True)
class AnalysisConfig:
    """Thresholds and traversal bounds for risk analysis."""

    max_depth: int = 3
    min_healthy_score: float = 7.5
    weak_dep_threshold: float = 5.0
    sensitivity_mode: Literal["strict", "neutral"] = "neutral"

    def __post_init__(self) -> None:
        if self.sensitivity_mode not in ("strict", "neutral"):
            raise ValueError("sensitivity_mode must be 'strict' or 'neutral'")


@dataclass(frozen=True)
class VulnerabilityRecord:
    """Represents a known OSV vulnerability entry."""

    vuln_id: str
    package_id: str
    ecosystem: str
    affected_versions: frozenset[str]
    severity: str
    summary: str

    def affects_version(self, version: str) -> bool:
        """Return True if the given version is listed as affected."""
        return not self.affected_versions or version in self.affected_versions


@dataclass
class PackageNode:
    """Represents a package node in a dependency tree."""

    package_id: str
    name: str
    ecosystem: str
    version: str
    scorecard_present: bool
    aggregate_score: float | None = None
    checks: dict[str, float] = field(default_factory=dict)
    dependencies: list[PackageNode] = field(default_factory=list)

    def is_weak_by_score(self, weak_threshold: float) -> bool:
        """Return True only when Scorecard data is present and below threshold."""
        if not self.scorecard_present or self.aggregate_score is None:
            return False
        return self.aggregate_score < weak_threshold


@dataclass(frozen=True)
class InheritedRiskFinding:
    """Represents a well-scored top-level project inheriting a risky transitive dep."""

    top_level_id: str
    top_level_name: str
    top_level_ecosystem: str
    top_level_score: float
    transitive_id: str
    transitive_name: str
    transitive_version: str
    depth: int
    path: tuple[str, ...]
    transitive_score: float | None
    scorecard_missing: bool
    osv_ids: tuple[str, ...]

    @property
    def reasons(self) -> list[str]:
        """Human-readable reasons why the transitive dependency is flagged."""
        reasons: list[str] = []
        if self.scorecard_missing:
            reasons.append("missing Scorecard data")
        elif self.transitive_score is not None and reasons_weak_score(self.transitive_score):
            reasons.append(f"weak Scorecard ({self.transitive_score:.1f})")
        if self.osv_ids:
            reasons.append(f"OSV: {', '.join(self.osv_ids)}")
        return reasons


def reasons_weak_score(score: float, threshold: float = 5.0) -> bool:
    """Helper for score comparison."""
    return score < threshold


@dataclass(frozen=True)
class SharedWeakPackage:
    """Represents a weak or vulnerable package shared across multiple top-level projects."""

    package_id: str
    name: str
    ecosystem: str
    aggregate_score: float | None
    scorecard_missing: bool
    osv_ids: tuple[str, ...]
    affected_top_level_projects: tuple[str, ...]
    max_observed_depth: int

    @property
    def project_count(self) -> int:
        """Number of distinct top-level projects reaching this package."""
        return len(self.affected_top_level_projects)


@dataclass
class AnalysisResult:
    """Aggregated results produced by SupplyChainAnalyzer."""

    config: AnalysisConfig
    failing_checks_by_ecosystem: dict[str, list[tuple[str, int, int]]]
    inherited_risk_findings: list[InheritedRiskFinding]
    shared_weak_packages: list[SharedWeakPackage]
    unindexed_packages: list[str]
    total_projects: int
    average_inherited_risk_score: float | None = None


class SupplyChainAnalyzer:
    """Ingests SBOM, Scorecard, and OSV datasets and evaluates inherited risk."""

    def __init__(
        self,
        projects: list[PackageNode],
        scorecards: dict[str, dict[str, Any] | None],
        vulnerabilities: list[VulnerabilityRecord],
        config: AnalysisConfig | None = None,
    ) -> None:
        self.projects = projects
        self.scorecards = scorecards
        self.vulnerabilities = vulnerabilities
        self.config = config or AnalysisConfig()

    @classmethod
    def from_json_files(
        cls,
        sbom_path: Path | str,
        scorecard_path: Path | str,
        osv_path: Path | str,
        config: AnalysisConfig | None = None,
    ) -> SupplyChainAnalyzer:
        """Load SBOM, Scorecard, and OSV JSON files from disk."""
        sbom_data = json.loads(Path(sbom_path).read_text(encoding="utf-8"))
        scorecard_data = json.loads(Path(scorecard_path).read_text(encoding="utf-8"))
        osv_data = json.loads(Path(osv_path).read_text(encoding="utf-8"))

        scorecard_map: dict[str, dict[str, Any] | None] = scorecard_data.get("packages", {})

        vulns: list[VulnerabilityRecord] = [
            VulnerabilityRecord(
                vuln_id=item["id"],
                package_id=item["package_id"],
                ecosystem=item.get("ecosystem", ""),
                affected_versions=frozenset(item.get("affected_versions", [])),
                severity=item.get("severity", "UNKNOWN"),
                summary=item.get("summary", ""),
            )
            for item in osv_data.get("vulnerabilities", [])
        ]

        projects: list[PackageNode] = [
            cls._build_node(raw_proj, scorecard_map)
            for raw_proj in sbom_data.get("projects", [])
        ]

        return cls(
            projects=projects,
            scorecards=scorecard_map,
            vulnerabilities=vulns,
            config=config,
        )

    @classmethod
    def _build_node(
        cls,
        raw: dict[str, Any],
        scorecard_map: dict[str, dict[str, Any] | None],
    ) -> PackageNode:
        """Recursively build a PackageNode while preserving missing Scorecard state."""
        pkg_id = raw["id"]
        sc_entry = scorecard_map.get(pkg_id)

        if sc_entry is None:
            scorecard_present = False
            aggregate_score: float | None = None
            checks: dict[str, float] = {}
        else:
            scorecard_present = True
            raw_agg = sc_entry.get("aggregate_score")
            aggregate_score = float(raw_agg) if raw_agg is not None else None
            checks = {
                k: float(v)
                for k, v in sc_entry.get("checks", {}).items()
                if v is not None
            }

        children = [
            cls._build_node(child, scorecard_map)
            for child in raw.get("dependencies", [])
        ]

        return PackageNode(
            package_id=pkg_id,
            name=raw.get("name", pkg_id),
            ecosystem=raw.get("ecosystem", "Unknown"),
            version=raw.get("version", "0.0.0"),
            scorecard_present=scorecard_present,
            aggregate_score=aggregate_score,
            checks=checks,
            dependencies=children,
        )

    def get_osv_ids_for(self, node: PackageNode) -> tuple[str, ...]:
        """Return matching OSV advisory IDs for a package node and version."""
        matches = [
            v.vuln_id
            for v in self.vulnerabilities
            if v.package_id == node.package_id and v.affects_version(node.version)
        ]
        return tuple(matches)

    def _is_weak_or_vulnerable(self, node: PackageNode) -> tuple[bool, bool, tuple[str, ...]]:
        """Determine whether a transitive dependency is weak by score or OSV-affected.

        Returns:
            (is_risky, scorecard_missing, osv_ids)
        """
        osv_ids = self.get_osv_ids_for(node)
        scorecard_missing = not node.scorecard_present or node.aggregate_score is None
        weak_score = (
            not scorecard_missing
            and node.aggregate_score is not None
            and node.aggregate_score < self.config.weak_dep_threshold
        )
        has_vuln = len(osv_ids) > 0
        missing_is_risky = scorecard_missing and self.config.sensitivity_mode == "strict"
        return (weak_score or missing_is_risky or has_vuln), scorecard_missing, osv_ids

    def compute_failing_checks_by_ecosystem(self) -> dict[str, list[tuple[str, int, int]]]:
        """Count Scorecard checks scoring < 5.0 grouped by ecosystem across indexed packages."""
        eco_totals: Counter[str] = Counter()
        eco_check_failures: dict[str, Counter[str]] = defaultdict(Counter)

        seen_ids: set[str] = set()
        for pkg_id, entry in self.scorecards.items():
            if pkg_id in seen_ids or entry is None:
                continue
            seen_ids.add(pkg_id)
            ecosystem = str(entry.get("ecosystem", "Unknown"))
            checks: dict[str, Any] = entry.get("checks", {})
            if not checks:
                continue
            eco_totals[ecosystem] += 1
            for check_name in SCORECARD_CHECKS:
                if check_name in checks and checks[check_name] is not None:
                    if float(checks[check_name]) < self.config.weak_dep_threshold:
                        eco_check_failures[ecosystem][check_name] += 1

        result: dict[str, list[tuple[str, int, int]]] = {}
        for ecosystem, total in sorted(eco_totals.items()):
            ranked = sorted(
                (
                    (check, eco_check_failures[ecosystem][check], total)
                    for check in SCORECARD_CHECKS
                    if eco_check_failures[ecosystem][check] > 0
                ),
                key=lambda item: (-item[1], item[0]),
            )
            result[ecosystem] = ranked
        return result

    def analyze(self) -> AnalysisResult:
        """Execute full inherited risk and shared weak package analysis."""
        failing_checks = self.compute_failing_checks_by_ecosystem()
        inherited_findings: list[InheritedRiskFinding] = []
        unindexed_seen: set[str] = set()

        # Track packages that are weak or OSV-affected across top-level projects
        shared_projects_map: dict[str, set[str]] = defaultdict(set)
        shared_node_meta: dict[str, PackageNode] = {}
        shared_osv_map: dict[str, tuple[str, ...]] = {}
        shared_max_depth: dict[str, int] = defaultdict(int)

        for project in self.projects:
            if not project.scorecard_present:
                unindexed_seen.add(project.package_id)

            top_healthy = (
                project.scorecard_present
                and project.aggregate_score is not None
                and project.aggregate_score >= self.config.min_healthy_score
            )

            self._walk_dependencies(
                node=project,
                current_depth=0,
                ancestry={project.package_id},
                path=(project.package_id,),
                top_project=project,
                top_healthy=top_healthy,
                findings_out=inherited_findings,
                unindexed_out=unindexed_seen,
                shared_projects_map=shared_projects_map,
                shared_node_meta=shared_node_meta,
                shared_osv_map=shared_osv_map,
                shared_max_depth=shared_max_depth,
            )

        shared_weak: list[SharedWeakPackage] = []
        for pkg_id, proj_ids in shared_projects_map.items():
            if len(proj_ids) >= 2:
                node_meta = shared_node_meta[pkg_id]
                shared_weak.append(
                    SharedWeakPackage(
                        package_id=pkg_id,
                        name=node_meta.name,
                        ecosystem=node_meta.ecosystem,
                        aggregate_score=node_meta.aggregate_score,
                        scorecard_missing=not node_meta.scorecard_present
                        or node_meta.aggregate_score is None,
                        osv_ids=shared_osv_map.get(pkg_id, ()),
                        affected_top_level_projects=tuple(sorted(proj_ids)),
                        max_observed_depth=shared_max_depth[pkg_id],
                    )
                )

        shared_weak.sort(
            key=lambda item: (
                -item.project_count,
                -len(item.osv_ids),
                item.aggregate_score if item.aggregate_score is not None else 99.0,
                item.package_id,
            )
        )

        inherited_findings.sort(
            key=lambda f: (
                -f.top_level_score,
                f.depth,
                f.top_level_id,
                f.transitive_id,
            )
        )

        inherited_scores = [
            finding.transitive_score
            if finding.transitive_score is not None
            else (0.0 if self.config.sensitivity_mode == "strict" else None)
            for finding in inherited_findings
        ]
        scored_findings = [score for score in inherited_scores if score is not None]
        average_inherited_risk_score = (
            sum(scored_findings) / len(scored_findings) if scored_findings else None
        )

        return AnalysisResult(
            config=self.config,
            failing_checks_by_ecosystem=failing_checks,
            inherited_risk_findings=inherited_findings,
            shared_weak_packages=shared_weak,
            unindexed_packages=sorted(unindexed_seen),
            total_projects=len(self.projects),
            average_inherited_risk_score=average_inherited_risk_score,
        )

    def _walk_dependencies(
        self,
        node: PackageNode,
        current_depth: int,
        ancestry: set[str],
        path: tuple[str, ...],
        top_project: PackageNode,
        top_healthy: bool,
        findings_out: list[InheritedRiskFinding],
        unindexed_out: set[str],
        shared_projects_map: dict[str, set[str]],
        shared_node_meta: dict[str, PackageNode],
        shared_osv_map: dict[str, tuple[str, ...]],
        shared_max_depth: dict[str, int],
    ) -> None:
        """Depth-first traversal bounded by config.max_depth."""
        if current_depth >= self.config.max_depth:
            return

        for dep in node.dependencies:
            if dep.package_id in ancestry:
                continue

            next_depth = current_depth + 1
            next_path = (*path, dep.package_id)

            if not dep.scorecard_present or dep.aggregate_score is None:
                unindexed_out.add(dep.package_id)

            is_risky, scorecard_missing, osv_ids = self._is_weak_or_vulnerable(dep)

            if is_risky:
                shared_projects_map[dep.package_id].add(top_project.package_id)
                shared_node_meta[dep.package_id] = dep
                shared_osv_map[dep.package_id] = osv_ids
                if next_depth > shared_max_depth[dep.package_id]:
                    shared_max_depth[dep.package_id] = next_depth

                if top_healthy and top_project.aggregate_score is not None:
                    findings_out.append(
                        InheritedRiskFinding(
                            top_level_id=top_project.package_id,
                            top_level_name=top_project.name,
                            top_level_ecosystem=top_project.ecosystem,
                            top_level_score=top_project.aggregate_score,
                            transitive_id=dep.package_id,
                            transitive_name=dep.name,
                            transitive_version=dep.version,
                            depth=next_depth,
                            path=next_path,
                            transitive_score=dep.aggregate_score,
                            scorecard_missing=scorecard_missing,
                            osv_ids=osv_ids,
                        )
                    )

            self._walk_dependencies(
                node=dep,
                current_depth=next_depth,
                ancestry=ancestry | {dep.package_id},
                path=next_path,
                top_project=top_project,
                top_healthy=top_healthy,
                findings_out=findings_out,
                unindexed_out=unindexed_out,
                shared_projects_map=shared_projects_map,
                shared_node_meta=shared_node_meta,
                shared_osv_map=shared_osv_map,
                shared_max_depth=shared_max_depth,
            )


def render_markdown_report(result: AnalysisResult) -> str:
    """Render a full Markdown report answering (a), (b), and (c)."""
    cfg = result.config
    lines: list[str] = [
        "# BEAR Inherited Risk Analysis Report",
        "",
        "## Configuration & Scope",
        "",
        f"- **Max Dependency Depth:** `{cfg.max_depth}`",
        f"- **Healthy Top-Level Scorecard Threshold:** `>= {cfg.min_healthy_score:.1f}`",
        f"- **Weak Dependency Scorecard Threshold:** `< {cfg.weak_dep_threshold:.1f}`",
        f"- **Sensitivity Mode:** `{cfg.sensitivity_mode}`",
        f"- **Top-Level Projects Evaluated:** `{result.total_projects}`",
        f"- **Average Inherited Risk Score:** "
        f"`{result.average_inherited_risk_score:.1f}`"
        if result.average_inherited_risk_score is not None
        else "- **Average Inherited Risk Score:** N/A",
        f"- **Average Calculation:** "
        f"{'Unscored findings count as 0.0.' if cfg.sensitivity_mode == 'strict' else 'Unscored findings are excluded.'}",
        f"- **UNSCORED Packages (Explicitly `null`/Missing):** "
        f"{', '.join(f'`{p}`' for p in result.unindexed_packages) if result.unindexed_packages else 'None'}",
        "",
        "---",
        "",
        "## (a) Common Failing Scorecard Checks by Ecosystem",
        "",
    ]

    if not result.failing_checks_by_ecosystem:
        lines.append("No Scorecard check data available.")
    else:
        for eco, checks in result.failing_checks_by_ecosystem.items():
            lines.append(f"### {eco}")
            lines.append("")
            if not checks:
                lines.append(f"No checks scored below `{cfg.weak_dep_threshold:.1f}` in {eco}.")
            else:
                lines.append("| Check | Failing Packages (< Threshold) | Indexed Ecosystem Packages |")
                lines.append("| --- | --- | --- |")
                for check_name, fail_count, total_count in checks:
                    lines.append(f"| `{check_name}` | {fail_count} | {total_count} |")
            lines.append("")

    lines.extend([
        "---",
        "",
        "## (b) Well-Scored Projects Inheriting Transitive Risk",
        "",
    ])

    if not result.inherited_risk_findings:
        lines.append(
            "No well-scored top-level projects inherited a weak or OSV-affected "
            "transitive dependency within the configured depth."
        )
    else:
        lines.append(
            "| Top-Level Project | Top Score | Transitive Dependency | Depth | "
            "Transitive Score | OSV Advisories | Dependency Path |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for item in result.inherited_risk_findings:
            score_str = (
                (
                    "UNSCORED (strict mode treats as 0.0)"
                    if cfg.sensitivity_mode == "strict"
                    else "UNSCORED"
                )
                if item.scorecard_missing or item.transitive_score is None
                else f"{item.transitive_score:.1f}"
            )
            osv_str = ", ".join(item.osv_ids) if item.osv_ids else "None"
            path_str = " -> ".join(item.path)
            lines.append(
                f"| `{item.top_level_id}` | {item.top_level_score:.1f} | "
                f"`{item.transitive_id}` (`{item.transitive_version}`) | {item.depth} | "
                f"{score_str} | {osv_str} | `{path_str}` |"
            )
    lines.append("")

    lines.extend([
        "---",
        "",
        "## (c) Shared Weak Packages Across Multiple Projects",
        "",
    ])

    if not result.shared_weak_packages:
        lines.append("No weak or OSV-affected packages were shared across 2 or more top-level projects.")
    else:
        lines.append(
            "| Shared Package | Ecosystem | Scorecard | OSV Advisories | "
            "Top-Level Projects Affected | Max Depth |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for pkg in result.shared_weak_packages:
            score_str = (
                (
                    "UNSCORED (strict mode treats as 0.0)"
                    if cfg.sensitivity_mode == "strict"
                    else "UNSCORED"
                )
                if pkg.scorecard_missing or pkg.aggregate_score is None
                else f"{pkg.aggregate_score:.1f}"
            )
            osv_str = ", ".join(pkg.osv_ids) if pkg.osv_ids else "None"
            projects_str = ", ".join(f"`{p}`" for p in pkg.affected_top_level_projects)
            lines.append(
                f"| `{pkg.package_id}` | {pkg.ecosystem} | {score_str} | "
                f"{osv_str} | {projects_str} ({pkg.project_count}) | {pkg.max_observed_depth} |"
            )
    lines.append("")

    return "\n".join(lines)