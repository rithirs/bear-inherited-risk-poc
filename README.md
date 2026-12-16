# `bear-inherited-risk-poc`

[![Terminal Demo](assets/demo.gif)](https://asciinema.org/a/mdo5kbQ8yMO9Ghrr)

A self-contained Python 3.11+ proof-of-concept (POC) demonstrating how **inherited supply chain risk** propagates across multi-ecosystem dependency trees (`PyPI` and `npm`), inspired by:

- **BEAR** (evaluating supply chain risk posture across open-source ecosystems)
- **OpenSSF Scorecard** (automated security posture checks scored `0.0`–`10.0`)
- **Syft SBOMs** (structured software bill of materials dependency edges)
- **GUAC** (graph-based correlation of packages, provenance/posture, and vulnerabilities)
- **OSV** (known vulnerability advisories mapped to specific package versions)

## Problem Statement

A top-level application or library may look healthy on paper—passing code review, maintaining active commits, and scoring `>= 7.5` on OpenSSF Scorecard—while depending transitively on unmaintained, unpinned, or vulnerable packages (`< 5.0` Scorecard score or active OSV advisories). Furthermore, a single weak transitive package shared across multiple top-level projects acts as a high-leverage systemic bottleneck.

## Architecture Diagram

```text
+-------------------+     +-----------------------+     +-----------------+
| data/             |     | data/                 |     | data/           |
| sample_sboms.json |     | sample_scorecards.json|     | sample_osv.json |
| (Syft-style edges)|     | (0-10 checks / null)  |     | (CVE/GHSA/OSV)  |
+---------+---------+     +-----------+-----------+     +--------+--------+
          |                           |                            |
          +-------------+-------------+--------------+-------------+
                        |                            |
                        v                            v
            +-----------------------+    +-----------------------+
            |   Directed Graph &    |    |  Explicit Posture &   |
            | Depth-Bounded Walker  |    | Vulnerability Resolver|
            |   (up to --max-depth) |    | (preserves 'missing') |
            +-----------+-----------+    +-----------+-----------+
                        |                            |
                        +-------------+--------------+
                                      |
                                      v
                        +---------------------------+
                        |     src/analyzer.py       |
                        | - Common failing checks   |
                        | - Inherited risk flags    |
                        | - Shared weak packages    |
                        +-------------+-------------+
                                      |
                        +-------------+-------------+
                        |                           |
                        v                           v
              +-------------------+       +-------------------+
              |  Terminal Summary |       |     report.md     |
              |  (src/cli.py)     |       | (Markdown report) |
              +-------------------+       +-------------------+
```

## How to Run

1. **Clone or create the project directory** and ensure Python 3.11+ is active.
2. *(Optional)* Install `pytest` to run the test suite:
   ```bash
   pip install -r requirements.txt
   ```
3. **Run the unit tests**:
   ```bash
   pytest -v
   ```
4. **Run the CLI analyzer**:
   ```bash
   python3 -m src.cli --max-depth 3 --min-healthy-score 7.5 --weak-dep-threshold 5.0 --sensitivity-mode neutral --output report.md
   ```

`--sensitivity-mode` accepts `strict` or `neutral` and defaults to `neutral`. Strict mode treats packages without aggregate Scorecard scores as inherited risk and counts each as `0.0` in the average inherited risk score. Neutral mode reports those packages as `UNSCORED`, excludes them from inherited-risk findings unless they have an OSV advisory, and omits them from the average.

## Sample Output (Summary)

```text
BEAR Inherited Risk POC — Analysis Summary
========================================
Max traversal depth: 3 | Healthy top-level threshold: >= 7.5 | Weak dep threshold: < 5.0

(a) Common Failing Scorecard Checks (< 5.0) by Ecosystem
  - PyPI: Pinned-Dependencies (3/5), Token-Permissions (2/5), Code-Review (2/5)
  - npm:  Token-Permissions (4/6), Pinned-Dependencies (3/6), Maintained (2/6)

(b) Well-Scored Projects Inheriting Transitive Risk
  - pypi:fastapi-gateway (score 8.6) -> inherits weak/vuln dep pypi:legacy-yaml-shim (depth 2, score 3.1, OSV: PYSEC-2024-9901)
  - npm:checkout-orchestrator (score 8.1) -> inherits weak/vuln dep npm:leftpad-utils-ext (depth 1, score 2.4, OSV: GHSA-xxxx-1111)

(c) Shared Weak Packages Across Top-Level Projects
  - pypi:legacy-yaml-shim: affects 2 top-level projects (score 3.1, 1 OSV advisory)
  - npm:leftpad-utils-ext: affects 2 top-level projects (score 2.4, 1 OSV advisory)

Report written to: report.md
```

## Design Trade-Offs

### 1. Missing Scorecard Data (`null` / Unindexed Packages)
- **Selectable sensitivity:** `strict` treats unscored dependencies as risky with a `0.0` average contribution; `neutral` preserves them as `UNSCORED`, excludes them from the numeric average, and only flags them when an OSV advisory matches.
- **Visible blind spots:** Unscored packages are listed separately in the report so security teams can distinguish missing posture data from measured weak posture.

### 2. Traversal Depth Limits (`--max-depth`)
- **Bounding blast radius and runtime:** Deep or cyclic dependency graphs can grow exponentially. Capping traversal at `--max-depth` (default `3`) keeps analysis fast and focused on realistic supply chain exposure, at the cost of omitting vulnerabilities hidden at depth `4+`.
- **Cycle protection:** Visited nodes along the active ancestry path are tracked so circular references never cause infinite recursion.

---
Disclosure: Partly vibe-coded using Gemini.