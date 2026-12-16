# BEAR Inherited Risk Analysis Report

## Configuration & Scope

- **Max Dependency Depth:** `3`
- **Healthy Top-Level Scorecard Threshold:** `>= 7.5`
- **Weak Dependency Scorecard Threshold:** `< 5.0`
- **Sensitivity Mode:** `strict`
- **Top-Level Projects Evaluated:** `5`
- **Average Inherited Risk Score:** `1.4`
- **Average Calculation:** Unscored findings count as 0.0.
- **UNSCORED Packages (Explicitly `null`/Missing):** `npm:internal-auth-bridge`, `npm:string-trim-legacy`, `pypi:unindexed-c-parser`

---

## (a) Common Failing Scorecard Checks by Ecosystem

### PyPI

| Check | Failing Packages (< Threshold) | Indexed Ecosystem Packages |
| --- | --- | --- |
| `Pinned-Dependencies` | 6 | 8 |
| `Token-Permissions` | 4 | 8 |
| `Code-Review` | 3 | 8 |
| `Maintained` | 2 | 8 |
| `Vulnerabilities` | 2 | 8 |

### npm

| Check | Failing Packages (< Threshold) | Indexed Ecosystem Packages |
| --- | --- | --- |
| `Token-Permissions` | 6 | 6 |
| `Pinned-Dependencies` | 5 | 6 |
| `Maintained` | 4 | 6 |
| `Code-Review` | 3 | 6 |
| `Vulnerabilities` | 2 | 6 |

---

## (b) Well-Scored Projects Inheriting Transitive Risk

| Top-Level Project | Top Score | Transitive Dependency | Depth | Transitive Score | OSV Advisories | Dependency Path |
| --- | --- | --- | --- | --- | --- | --- |
| `pypi:fastapi-gateway` | 8.6 | `pypi:legacy-yaml-shim` (`1.0.4`) | 2 | 3.1 | PYSEC-2024-9901 | `pypi:fastapi-gateway -> pypi:starlette-ext -> pypi:legacy-yaml-shim` |
| `pypi:fastapi-gateway` | 8.6 | `pypi:unindexed-c-parser` (`0.3.1`) | 3 | UNSCORED (strict mode treats as 0.0) | None | `pypi:fastapi-gateway -> pypi:starlette-ext -> pypi:legacy-yaml-shim -> pypi:unindexed-c-parser` |
| `npm:checkout-orchestrator` | 8.1 | `npm:leftpad-utils-ext` (`1.1.2`) | 1 | 2.4 | GHSA-9988-7766-1111 | `npm:checkout-orchestrator -> npm:leftpad-utils-ext` |
| `npm:checkout-orchestrator` | 8.1 | `npm:string-trim-legacy` (`0.4.0`) | 2 | UNSCORED (strict mode treats as 0.0) | None | `npm:checkout-orchestrator -> npm:leftpad-utils-ext -> npm:string-trim-legacy` |

---

## (c) Shared Weak Packages Across Multiple Projects

| Shared Package | Ecosystem | Scorecard | OSV Advisories | Top-Level Projects Affected | Max Depth |
| --- | --- | --- | --- | --- | --- |
| `npm:leftpad-utils-ext` | npm | 2.4 | GHSA-9988-7766-1111 | `npm:checkout-orchestrator`, `npm:partner-webhook-relay` (2) | 1 |
| `pypi:legacy-yaml-shim` | PyPI | 3.1 | PYSEC-2024-9901 | `pypi:batch-etl-worker`, `pypi:fastapi-gateway` (2) | 2 |
