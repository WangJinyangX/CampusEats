# CampusEats

CampusEats is a multi-campus, multi-store ordering application. It supports joint checkout, simulated payment and refunds, fulfillment, after-sales, and separate staff and customer clients. Real payment, notification and production deployment boundaries are documented in [current verification](docs/verification/current.md).

## Development entry points

- Java 21 / Maven: `campuseats-common` (shared utilities), `campuseats-api` (commands), `campuseats-server` (Spring Boot, MySQL, Redis).
- `frontend/admin`: Vue 3 staff applications; `frontend/client`: uni-app H5 and WeChat mini-program. Both consume `frontend/contracts`. Shared demo assets and their Vite middleware live in `frontend/shared`. Keep the public URL `/demo-images/dish.svg` consistent with Nginx.
- Follow [development](docs/development.md), [architecture](docs/platform-architecture.md), and [contributing](CONTRIBUTING.md).
- Root `compose.yaml` is the source deployment entry; production and cluster-test scenarios live in `deploy/compose/`. Service-specific backend build files follow `campuseats-server/`; shared Web and dependency image recipes live in `deploy/docker/`. All image builds use the repository root context. Read [deployment](docs/platform-deployment.md) and [operations](docs/operations.md) before touching runtime resources.
- Never use real user, payment, or notification data in tests. Use isolated synthetic fixtures and documented simulation. Keep authorization, tenant/store scope, transactional inventory, payment/refund idempotency, and fulfillment state boundaries.

## Checks

- Run `mvn -B -ntp clean verify` with Java 21; integration tests need Docker. Never silently count skipped integration tests as a pass.
- Install dependency lockfiles with `npm ci --prefix frontend/admin` and `npm ci --prefix frontend/client --include=optional`; run toolchain tests, typecheck and builds for each supported frontend target.
- Run `node --test frontend/contracts/paged-list.test.mjs` for the shared paging flow, and regenerate API types with `node scripts/generate-contracts.mjs` when contract changes require it.
- Check [.github/workflows/verify.yml](.github/workflows/verify.yml) and [.github/workflows/security.yml](.github/workflows/security.yml) for full CI verification. Do not bypass failing tests.
- Keep private environment files, credentials, uploads and operational evidence in ignored local storage; follow [SECURITY.md](SECURITY.md). A local operator may keep private maintenance information in `.local/`, which is not a public source of project requirements.

## Delivery

Use a focused branch and PR against the default branch. Changes affecting checkout, inventory, finance or fulfillment need business regressions for impacted user and staff flows. Distinguish static, isolated, simulated and real external verification, and record relevant release limitations. Preserve existing data and verify backups/restore before an authorized upgrade; never remove unrelated container resources. Do not change versions or publish artifacts outside a verified release.
