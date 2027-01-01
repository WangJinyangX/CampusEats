# Optional maintained Prometheus monitoring support 3.13.7

This directory is the source-side entry for the optional CampusEats monitoring support release. It is independent of the core application images and does not alter the default Compose profile. The source baseline in the manifest is CampusEats `60b140ac6fd0cf6f58aa279806e99d17f0aa9d54`; the maintained Prometheus tree and official tracing source patch are identified in the companion.

The explicit non-Latest tag is `monitoring-support-prometheus-3.13.7-r1`. Its source-first companion and external manifest are the only source release files; see `SHA256SUMS`. The archived `SOURCE-CONTENTS.json` maps all source and original notice members with hashes and roles. The accompanying Dockerfile, default config and reproduction role description are the exact reviewed source materials also included in that companion. They are not an independently rebuilt image or a complete standalone build context: use the source companion's relative tree, maintained locks/patch and documented build roles.

This source-side commit does not activate a runtime or assert complete legal and runtime acceptance. `SOURCE.md`, `NOTICE.md`, the external source manifest and the original retained materials disclose the actual source, role and coverage limits. No runtime archive is provided by this source-side commit.
