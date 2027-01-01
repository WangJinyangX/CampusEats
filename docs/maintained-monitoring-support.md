# Optional maintained Prometheus monitoring support

This is an explicit, separate support lane for the optional monitoring profile. It is not an additional application GHCR package and does not change the core application image release or the legacy upstream monitoring defaults. Do not claim the legacy upstream reference is this maintained image.

The tracked `deploy/production/monitoring/maintained-prometheus-support.json` must be enabled with **actual** source-first public release asset pins, the exact tested native Docker-save archive size/SHA256 and verified image identities before use. The disabled template is not an installation. Never replace these with an invented remote image digest or an unverified URL. The loader accepts only the same-repository explicit public support release, checks its archive and its loaded identity, and assigns a dedicated local tag without replacing a different image. It does not use GitHub credentials or pull another image. Source asset identities remain in the manifest; consult them when redistributing.

## Install and start the supported optional monitoring role

From the project root using PowerShell 7 on the supported Linux/amd64 Docker engine:

```powershell
$support = & ./scripts/load-verified-monitoring-support.ps1
$env:PROMETHEUS_SUPPORT_IMAGE = $support.LocalTag
docker compose --project-directory . --env-file .env.production -f deploy/compose/compose.production.yaml -f deploy/compose/compose.monitoring-maintained.yaml --profile monitoring up -d prometheus alertmanager grafana
```

The explicit overlay changes only Prometheus to the verified local support tag with `pull_policy: never`. Retain the original production prerequisites, monitoring network/bind/security configuration, data volumes, and Alertmanager/Grafana pinned references as documented in [production deployment](production-deployment.md). Keep using both compose files for later monitoring administration. Do not delete existing monitoring data volumes to switch versions.

The original rule acceptance entry point remains:

```powershell
pwsh -NoProfile -File ./scripts/tests/test-prometheus-rules.ps1
```

It loads/verifies the same support archive and executes both original `promtool check rules alerts.yml` and `promtool test rules alerts.test.yml` against the verified local identity with no network or pull. The temporary synthetic scratch is bounded and not a product or user data volume. The original Verify step also scans precisely this same tested local identity, with the same full Go helper scan and risk gate; it does not download the archive a second time. The existing core publishing workflow is unchanged. A source-only preview or rule success is not a claim of anonymous installation, current security scan, G11/G12 or full release acceptance; actual support artifacts and release proof must be provided separately.
