"""Unit tests for SupplyChainAnalyzer and report generation."""

from __future__ import annotations

from pathlib import Path

from src.analyzer import (
    AnalysisConfig,
    PackageNode,
    SupplyChainAnalyzer,
    VulnerabilityRecord,
    render_markdown_report,
)

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def test_transitive_risk_propagation_and_osv_detection() -> None:
    analyzer = SupplyChainAnalyzer.from_json_files(
        sbom_path=DATA_DIR / "sample_sboms.json",
        scorecard_path=DATA_DIR / "sample_scorecards.json",
        osv_path=DATA_DIR / "sample_osv.json",
        config=AnalysisConfig(max_depth=3, min_healthy_score=7.5, weak_dep_threshold=5.0),
    )
    result = analyzer.analyze()

    # pypi:fastapi-gateway (8.6) inherits weak + OSV-affected pypi:legacy-yaml-shim (3.1) at depth 2
    fastapi_findings = [
        f for f in result.inherited_risk_findings if f.top_level_id == "pypi:fastapi-gateway"
    ]
    assert any(
        f.transitive_id == "pypi:legacy-yaml-shim"
        and f.depth == 2
        and "PYSEC-2024-9901" in f.osv_ids
        for f in fastapi_findings
    )

    # npm:checkout-orchestrator (8.1) inherits weak + OSV-affected npm:leftpad-utils-ext (2.4) at depth 1
    checkout_findings = [
        f for f in result.inherited_risk_findings if f.top_level_id == "npm:checkout-orchestrator"
    ]
    assert any(
        f.transitive_id == "npm:leftpad-utils-ext"
        and f.depth == 1
        and "GHSA-9988-7766-1111" in f.osv_ids
        for f in checkout_findings
    )


def test_missing_scorecard_not_treated_as_zero_score() -> None:
    unindexed_dep = PackageNode(
        package_id="pypi:unindexed-c-parser",
        name="unindexed-c-parser",
        ecosystem="PyPI",
        version="0.3.1",
        scorecard_present=False,
        aggregate_score=None,
        dependencies=[],
    )
    top_project = PackageNode(
        package_id="pypi:healthy-app",
        name="healthy-app",
        ecosystem="PyPI",
        version="1.0.0",
        scorecard_present=True,
        aggregate_score=8.5,
        dependencies=[unindexed_dep],
    )

    analyzer = SupplyChainAnalyzer(
        projects=[top_project],
        scorecards={"pypi:healthy-app": {"ecosystem": "PyPI", "aggregate_score": 8.5, "checks": {}}},
        vulnerabilities=[],
        config=AnalysisConfig(
            max_depth=3,
            min_healthy_score=7.5,
            weak_dep_threshold=5.0,
            sensitivity_mode="neutral",
        ),
    )
    assert not unindexed_dep.is_weak_by_score(weak_threshold=5.0)

    result = analyzer.analyze()
    # Without OSV vulnerabilities or a score < 5.0, an unindexed package must not be flagged as weak
    assert result.inherited_risk_findings == []
    assert "pypi:unindexed-c-parser" in result.unindexed_packages
    assert result.average_inherited_risk_score is None


def test_sensitivity_modes_handle_unscored_dependencies_without_skewing_average() -> None:
    unscored_dep = PackageNode(
        package_id="pypi:unscored-dep",
        name="unscored-dep",
        ecosystem="PyPI",
        version="1.0.0",
        scorecard_present=False,
    )
    weak_dep = PackageNode(
        package_id="pypi:weak-dep",
        name="weak-dep",
        ecosystem="PyPI",
        version="1.0.0",
        scorecard_present=True,
        aggregate_score=4.0,
    )
    top_project = PackageNode(
        package_id="pypi:healthy-app",
        name="healthy-app",
        ecosystem="PyPI",
        version="1.0.0",
        scorecard_present=True,
        aggregate_score=8.5,
        dependencies=[unscored_dep, weak_dep],
    )
    scorecards = {
        "pypi:healthy-app": {"ecosystem": "PyPI", "aggregate_score": 8.5, "checks": {}},
        "pypi:weak-dep": {"ecosystem": "PyPI", "aggregate_score": 4.0, "checks": {}},
    }

    neutral = SupplyChainAnalyzer(
        projects=[top_project],
        scorecards=scorecards,
        vulnerabilities=[],
        config=AnalysisConfig(sensitivity_mode="neutral"),
    ).analyze()
    strict = SupplyChainAnalyzer(
        projects=[top_project],
        scorecards=scorecards,
        vulnerabilities=[],
        config=AnalysisConfig(sensitivity_mode="strict"),
    ).analyze()

    assert [finding.transitive_id for finding in neutral.inherited_risk_findings] == [
        "pypi:weak-dep"
    ]
    assert neutral.average_inherited_risk_score == 4.0
    assert "pypi:unscored-dep" in neutral.unindexed_packages

    strict_findings = {finding.transitive_id for finding in strict.inherited_risk_findings}
    assert strict_findings == {"pypi:unscored-dep", "pypi:weak-dep"}
    assert strict.average_inherited_risk_score == 2.0

    neutral_report = render_markdown_report(neutral)
    strict_report = render_markdown_report(strict)
    assert "UNSCORED" in neutral_report
    assert "UNSCORED (strict mode treats as 0.0)" in strict_report
    assert "- **Average Inherited Risk Score:** `4.0`" in neutral_report
    assert "- **Average Inherited Risk Score:** `2.0`" in strict_report


def test_depth_cutoff_excludes_deeper_nodes() -> None:
    # In sample_sboms.json, pypi:depth4-stale-util (score 1.5, PYSEC-2023-4410) sits at depth 3
    # under pypi:batch-etl-worker (score 6.4). Test a dedicated depth-4 chain with a healthy top node.
    depth4_vuln_pkg = PackageNode(
        package_id="pypi:very-deep-vuln",
        name="very-deep-vuln",
        ecosystem="PyPI",
        version="0.1.0",
        scorecard_present=True,
        aggregate_score=1.0,
        dependencies=[],
    )
    d3 = PackageNode("pypi:d3", "d3", "PyPI", "1.0", True, 8.0, dependencies=[depth4_vuln_pkg])
    d2 = PackageNode("pypi:d2", "d2", "PyPI", "1.0", True, 8.0, dependencies=[d3])
    d1 = PackageNode("pypi:d1", "d1", "PyPI", "1.0", True, 8.0, dependencies=[d2])
    root = PackageNode("pypi:root", "root", "PyPI", "1.0", True, 9.0, dependencies=[d1])

    vulns = [
        VulnerabilityRecord(
            vuln_id="PYSEC-2025-0001",
            package_id="pypi:very-deep-vuln",
            ecosystem="PyPI",
            affected_versions=frozenset({"0.1.0"}),
            severity="CRITICAL",
            summary="Deep vuln",
        )
    ]

    analyzer_depth3 = SupplyChainAnalyzer(
        projects=[root],
        scorecards={},
        vulnerabilities=vulns,
        config=AnalysisConfig(max_depth=3, min_healthy_score=7.5, weak_dep_threshold=5.0),
    )
    assert analyzer_depth3.analyze().inherited_risk_findings == []

    analyzer_depth4 = SupplyChainAnalyzer(
        projects=[root],
        scorecards={},
        vulnerabilities=vulns,
        config=AnalysisConfig(max_depth=4, min_healthy_score=7.5, weak_dep_threshold=5.0),
    )
    findings_d4 = analyzer_depth4.analyze().inherited_risk_findings
    assert len(findings_d4) == 1
    assert findings_d4[0].transitive_id == "pypi:very-deep-vuln"
    assert findings_d4[0].depth == 4


def test_dependency_cycle_is_skipped_during_traversal() -> None:
    first = PackageNode("pypi:first", "first", "PyPI", "1.0", True, 4.0)
    second = PackageNode("pypi:second", "second", "PyPI", "1.0", True, 3.0)
    root = PackageNode(
        "pypi:root",
        "root",
        "PyPI",
        "1.0",
        True,
        9.0,
        dependencies=[first],
    )
    first.dependencies.append(second)
    second.dependencies.append(first)

    result = SupplyChainAnalyzer(
        projects=[root],
        scorecards={},
        vulnerabilities=[],
        config=AnalysisConfig(max_depth=3),
    ).analyze()

    assert [
        (finding.transitive_id, finding.depth, finding.path)
        for finding in result.inherited_risk_findings
    ] == [
        ("pypi:first", 1, ("pypi:root", "pypi:first")),
        ("pypi:second", 2, ("pypi:root", "pypi:first", "pypi:second")),
    ]


def test_max_depth_one_and_three_include_expected_dependency_levels() -> None:
    depth3 = PackageNode("pypi:depth3", "depth3", "PyPI", "1.0", True, 3.0)
    depth2 = PackageNode(
        "pypi:depth2",
        "depth2",
        "PyPI",
        "1.0",
        True,
        4.0,
        dependencies=[depth3],
    )
    depth1 = PackageNode(
        "pypi:depth1",
        "depth1",
        "PyPI",
        "1.0",
        True,
        4.5,
        dependencies=[depth2],
    )
    root = PackageNode(
        "pypi:root",
        "root",
        "PyPI",
        "1.0",
        True,
        9.0,
        dependencies=[depth1],
    )

    def analyze_at_depth(max_depth: int) -> list[tuple[str, int]]:
        return [
            (finding.transitive_id, finding.depth)
            for finding in SupplyChainAnalyzer(
                projects=[root],
                scorecards={},
                vulnerabilities=[],
                config=AnalysisConfig(max_depth=max_depth),
            ).analyze().inherited_risk_findings
        ]

    assert analyze_at_depth(1) == [("pypi:depth1", 1)]
    assert analyze_at_depth(3) == [
        ("pypi:depth1", 1),
        ("pypi:depth2", 2),
        ("pypi:depth3", 3),
    ]


def test_shared_weak_package_ranking_breaks_ties_by_package_id() -> None:
    shared_packages = [
        PackageNode("pypi:zeta", "zeta", "PyPI", "1.0", True, 4.0),
        PackageNode("pypi:beta", "beta", "PyPI", "1.0", True, 4.0),
        PackageNode("pypi:alpha", "alpha", "PyPI", "1.0", True, 4.0),
    ]
    projects = [
        PackageNode(
            f"pypi:root-{name}",
            f"root-{name}",
            "PyPI",
            "1.0",
            True,
            9.0,
            dependencies=shared_packages,
        )
        for name in ("one", "two")
    ]

    result = SupplyChainAnalyzer(
        projects=projects,
        scorecards={},
        vulnerabilities=[],
        config=AnalysisConfig(max_depth=1),
    ).analyze()

    assert [package.package_id for package in result.shared_weak_packages] == [
        "pypi:alpha",
        "pypi:beta",
        "pypi:zeta",
    ]
    assert all(package.project_count == 2 for package in result.shared_weak_packages)


def test_shared_weak_package_ranking_and_report_rendering() -> None:
    analyzer = SupplyChainAnalyzer.from_json_files(
        sbom_path=DATA_DIR / "sample_sboms.json",
        scorecard_path=DATA_DIR / "sample_scorecards.json",
        osv_path=DATA_DIR / "sample_osv.json",
        config=AnalysisConfig(max_depth=3, min_healthy_score=7.5, weak_dep_threshold=5.0),
    )
    result = analyzer.analyze()

    assert len(result.shared_weak_packages) == 2
    shared_ids = {pkg.package_id for pkg in result.shared_weak_packages}
    assert shared_ids == {"pypi:legacy-yaml-shim", "npm:leftpad-utils-ext"}
    for pkg in result.shared_weak_packages:
        assert pkg.project_count == 2

    markdown = render_markdown_report(result)
    assert "## (a) Common Failing Scorecard Checks by Ecosystem" in markdown
    assert "## (b) Well-Scored Projects Inheriting Transitive Risk" in markdown
    assert "## (c) Shared Weak Packages Across Multiple Projects" in markdown