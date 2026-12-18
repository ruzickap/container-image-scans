# Container Image Scans

![Vibe coded](https://img.shields.io/badge/vibe_coded-AI-blueviolet)

Compare CVE findings across container images using
[trivy](https://trivy.dev/), [grype](https://github.com/anchore/grype),
[Wiz CLI](https://docs.wiz.io/docs/use-wiz-cli) and
[Aikido Local Scanner](https://help.aikido.dev/code-scanning/local-code-scanning)
scanners. Results are stored in [Amazon DynamoDB](https://aws.amazon.com/dynamodb/)
and shown by a dashboard (Vite + Svelte) on GitHub Pages:
`https://ruzickap.github.io/container-image-scans/`.

> [!NOTE]
> This project is vibe-coded: it was written mostly by AI coding agents.

## Table of Contents

- [Architecture](#architecture)
- [Container Images](#container-images)
- [Prerequisites](#prerequisites)
- [AWS Infrastructure](#aws-infrastructure)
- [Data Model](#data-model)
- [Local Development](#local-development)
- [GitHub Actions](#github-actions)
- [Project Structure](#project-structure)

## Architecture

```mermaid
flowchart LR
  GHA["GitHub Actions (nightly, OIDC)"]
  TRIVY["trivy"]
  GRYPE["grype"]
  WIZCLI["wizcli"]
  AIKIDO["aikido"]
  DB[("DynamoDB container-image-scans")]
  COGNITO["Cognito identity pool (guest)"]
  WEB["Dashboard (GitHub Pages)"]

  GHA --> TRIVY
  GHA --> GRYPE
  GHA --> WIZCLI
  GHA --> AIKIDO
  GHA -- "BatchWriteItem" --> DB
  WEB -- "guest credentials" --> COGNITO
  WEB -- "Query" --> DB
```

There is no backend: the browser gets read-only guest credentials from
Cognito and queries DynamoDB directly. Everything stays in the AWS Always
Free tier. The browser keeps what it read in its Cache Storage: `CVES`
partitions for good (they never change), the rest until the next upload
run finishes (`finished_at` of the newest `DAYS` item) - a repeated visit
reads almost nothing from the table (2 RCU only).

## Container Images

`images.yml` is the source of truth: groups (language / purpose) with images
from different vendors. Only rolling tags (`latest`, `alpine`, `slim`, ...) are
used, so the list never pins an old version. The next scan picks up added or
changed images.

```yaml
php:
  description: PHP interpreter
  images:
    chainguard:                      # vendor - a column on the dashboard
      image: cgr.dev/chainguard/php:latest
      description: Chainguard Image on Wolfi OS - minimal, no shell
```

```text
images.yml
├── python · Python interpreter
│   ├── docker       docker.io/python:alpine                           Docker Official Image on Alpine Linux (musl)
│   ├── docker-slim  docker.io/python:slim                             Docker Official Image on Debian (slim variant)
│   ├── dhi          dhi.io/python:3                                   Docker Hardened Image on Debian - minimal, no shell
│   ├── aikido       public.ecr.aws/aikido-dev/python:3-alpine         Aikido Image - Docker Official Image on Alpine, patched CVEs
│   ├── distroless   gcr.io/distroless/python3:latest                  Google distroless on Debian - no shell, no package manager
│   ├── chainguard   cgr.dev/chainguard/python:latest                  Chainguard Image on Wolfi OS - minimal, no shell
│   └── hummingbird  quay.io/hummingbird/python:latest                 Red Hat Hardened Image (Project Hummingbird) - distroless
│
├── node · Node.js JavaScript runtime
│   ├── docker       docker.io/node:alpine                             Docker Official Image on Alpine Linux (musl)
│   ├── docker-slim  docker.io/node:slim                               Docker Official Image on Debian (slim variant)
│   ├── dhi          dhi.io/node:26                                    Docker Hardened Image on Debian - minimal, no shell
│   ├── aikido       public.ecr.aws/aikido-dev/node:alpine             Aikido Image - Docker Official Image on Alpine, patched CVEs
│   ├── chainguard   cgr.dev/chainguard/node:latest                    Chainguard Image on Wolfi OS - minimal, no shell
│   ├── hummingbird  quay.io/hummingbird/nodejs:latest                 Red Hat Hardened Image (Project Hummingbird) - distroless
│   └── suse         registry.suse.com/bci/nodejs:latest               SUSE Base Container Image (BCI) on SUSE Linux Enterprise
│
├── php · PHP interpreter
│   ├── docker       docker.io/php:alpine                              Docker Official Image on Alpine Linux (musl), PHP CLI
│   ├── dhi          dhi.io/php:8                                      Docker Hardened Image on Debian - minimal, no shell, PHP CLI
│   ├── aikido       public.ecr.aws/aikido-dev/php:alpine              Aikido Image - Docker Official Image on Alpine, patched CVEs
│   ├── chainguard   cgr.dev/chainguard/php:latest                     Chainguard Image on Wolfi OS - minimal, no shell
│   ├── hummingbird  quay.io/hummingbird/php:latest                    Red Hat Hardened Image (Project Hummingbird) - distroless
│   └── suse         registry.suse.com/bci/php:latest                  SUSE Base Container Image (BCI) on SUSE Linux Enterprise
│
├── nginx · nginx web server and reverse proxy
│   ├── docker       docker.io/nginx:alpine                            Docker Official Image on Alpine Linux (mainline release)
│   ├── dhi          dhi.io/nginx:1                                    Docker Hardened Image on Debian - minimal, no shell
│   ├── aikido       public.ecr.aws/aikido-dev/nginx:stable-alpine     Aikido Image - Docker Official Image on Alpine (stable), patched CVEs
│   ├── chainguard   cgr.dev/chainguard/nginx:latest                   Chainguard Image on Wolfi OS - minimal, no shell
│   ├── hummingbird  quay.io/hummingbird/nginx:latest                  Red Hat Hardened Image (Project Hummingbird) - distroless
│   ├── suse         registry.suse.com/suse/nginx:latest               SUSE application image on SUSE Linux Enterprise
│   └── ubuntu       docker.io/ubuntu/nginx:latest                     Canonical image on Ubuntu LTS
│
├── ruby · Ruby interpreter
│   ├── docker       docker.io/ruby:alpine                             Docker Official Image on Alpine Linux (musl)
│   ├── docker-slim  docker.io/ruby:slim                               Docker Official Image on Debian (slim variant)
│   ├── dhi          dhi.io/ruby:4                                     Docker Hardened Image on Debian - minimal, no shell
│   ├── aikido       public.ecr.aws/aikido-dev/ruby:slim               Aikido Image - Docker Official Image on Debian (slim), patched CVEs
│   ├── chainguard   cgr.dev/chainguard/ruby:latest                    Chainguard Image on Wolfi OS - minimal, no shell
│   ├── hummingbird  quay.io/hummingbird/ruby:latest                   Red Hat Hardened Image (Project Hummingbird) - distroless
│   └── suse         registry.suse.com/bci/ruby:latest                 SUSE Base Container Image (BCI) on SUSE Linux Enterprise
│
├── java · Java runtime (OpenJDK distributions)
│   ├── temurin      docker.io/eclipse-temurin:latest                  Eclipse Temurin JDK (Adoptium) - Docker Official Image on Ubuntu
│   ├── corretto     docker.io/amazoncorretto:latest                   Amazon Corretto JDK - Amazon's OpenJDK build
│   ├── dhi          dhi.io/eclipse-temurin:25                         Docker Hardened Image - Eclipse Temurin JRE on Debian, no shell
│   ├── aikido       public.ecr.aws/aikido-dev/eclipse-temurin:25-jre  Aikido Image - Eclipse Temurin JRE on Ubuntu, patched CVEs
│   ├── chainguard   cgr.dev/chainguard/jre:latest                     Chainguard JRE on Wolfi OS - minimal, no shell
│   ├── hummingbird  quay.io/hummingbird/openjdk:latest                Red Hat Hardened Image (Project Hummingbird) - distroless
│   └── suse         registry.suse.com/bci/openjdk:latest              SUSE Base Container Image (BCI) on SUSE Linux Enterprise
│
├── dotnet · ASP.NET Core runtime
│   ├── microsoft    mcr.microsoft.com/dotnet/aspnet:latest            Microsoft official image on Debian
│   ├── dhi          dhi.io/aspnetcore:11                              Docker Hardened Image on Debian - minimal, no shell
│   ├── chainguard   cgr.dev/chainguard/aspnet-runtime:latest          Chainguard Image on Wolfi OS - minimal, no shell
│   └── hummingbird  quay.io/hummingbird/aspnet-runtime:latest         Red Hat Hardened Image (Project Hummingbird) - distroless
│
└── base · Minimal base OS images
    ├── alpine       docker.io/alpine:latest                           Alpine Linux - Docker Official Image (musl, BusyBox)
    ├── debian       docker.io/debian:stable-slim                      Debian stable - Docker Official Image (slim variant)
    ├── ubuntu       docker.io/ubuntu:latest                           Ubuntu LTS - Docker Official Image
    ├── amazonlinux  public.ecr.aws/amazonlinux/amazonlinux:latest     Amazon Linux - official image from Amazon ECR Public
    ├── distroless   gcr.io/distroless/static:latest                   Google distroless static - for static binaries, no libc
    ├── dhi          dhi.io/debian-base:trixie                         Docker Hardened Image - minimal Debian base
    ├── aikido       public.ecr.aws/aikido-dev/debian:trixie-slim      Aikido Image - Debian trixie (slim), patched CVEs
    ├── chainguard   cgr.dev/chainguard/static:latest                  Chainguard static on Wolfi OS - for static binaries
    └── hummingbird  quay.io/hummingbird/core-runtime:latest           Red Hat Hardened Image (Project Hummingbird) - minimal runtime
```

Keep this tree in sync with `images.yml`.

## Prerequisites

- [mise](https://mise.jdx.dev/) (`curl https://mise.run | sh`) - manages
  Bun, grype, trivy, wizcli, and [uv](https://docs.astral.sh/uv/) via
  `mise.toml`.
  uv installs Python (`.python-version`) and the scanner dependencies
  (`uv.lock`). Run `mise install` after cloning
- [Docker](https://www.docker.com/) (for running scans locally)

## AWS Infrastructure

The DynamoDB table, the Cognito identity pool, the IAM roles, and the
alerts are managed by OpenTofu in
[`ruzickap/my-git-projects/opentofu/aws`](https://github.com/ruzickap/my-git-projects/tree/main/opentofu/aws)
(account `my-aws`, region `eu-central-1`). This repository only uses them:

| Resource                                             | Used by                                             |
|------------------------------------------------------|-----------------------------------------------------|
| DynamoDB table `container-image-scans`               | `scripts/scan_and_upload.py` (write), `web/` (read) |
| Cognito identity pool                                | `web/` - guest `GetItem` / `BatchGetItem` / `Query` |
| IAM role `GitHubOidc-ruzickap-container-image-scans` | GitHub Actions (OIDC) - write to the table          |

The role ARN is stored as the `CONTAINER_IMAGE_SCANS_AWS_ROLE_TO_ASSUME`
Actions secret. The identity pool ID, region, and table name are public and
set in `web/src/lib/dynamodb.ts`.

The table has only 2 RCU / 25 WCU (free tier): writes are throttled and
retried, the dashboard reads only small partitions (no `Scan`).

## Data Model

One table, partition key `pk`, sort key `sk` (both strings). Every item
has `expires_at` (epoch seconds) - DynamoDB TTL deletes it two years after
the scan.

| Item        | `pk`                                           | `sk`                              | Attributes                                                                                                                                                                                                                                                                               |
|-------------|------------------------------------------------|-----------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Latest scan | `LATEST`                                       | `<group>#<vendor>#<scanner>`      | `group`, `group_description`, `vendor`, `image`, `image_description`, `scanner`, `scanner_version`, `scanner_db`, `image_digest`, `image_size`, `image_created`, `scanned_at`, `cves_pk`, `cve_total`, `cve_critical`, `cve_high`, `cve_medium`, `cve_low`, `cve_fixable`, `top_fixable` |
| History     | `HISTORY#<group>`                              | `<scanned_at>#<vendor>#<scanner>` | Like the latest scan, without `group_description` and `image_description`                                                                                                                                                                                                                |
| CVE         | `CVES#<group>#<vendor>#<scanner>#<scanned_at>` | `<CVE ID>#<package>`              | `cve_id`, `severity`, `description`, `url`, `package_name`, `installed_version`, `fixed_version`                                                                                                                                                                                         |
| Lifecycle   | `LIFECYCLE#<group>#<vendor>#<scanner>`         | `<CVE ID>#<package>`              | `cve_id`, `severity`, `package_name`, `installed_version`, `fixed_version`, `first_seen` (first scan with the CVE), `fix_seen` (first scan with a fixed version), `removed_at` (first scan without the CVE)                                                                              |
| Day         | `DAYS`                                         | `<YYYY-MM-DD>`                    | `finished_at` (when the run finished, the days are for the raw data day list)                                                                                                                                                                                                            |

- `image_size` is the uncompressed size in bytes, `image_created` the
  creation date of the image (`docker image inspect`), `cve_fixable` the
  CVEs with a fixed version, `top_fixable` (`LATEST` only) the worst 8 of
  them - the dashboard popup reads no CVE partition
- `image_platform` / `image_platform_digest` (`LATEST` and `HISTORY`) are
  the pulled - so scanned - build of a multi-platform image (e.g.
  `linux/arm64` on the nightly runner) and its digest from the image index
  (`docker manifest inspect`); `image_digest` is of the image index (all
  platforms). The dashboard shows both
- Docker Hardened Images also have `image_definition` in `LATEST` and
  `HISTORY` (label `com.docker.dhi.definition`, e.g.
  `image/python/debian-13/3.15`) - the Docker Hub CVE page of the image
  needs it. The dashboard links the vendor CVE pages of Docker Hardened,
  Chainguard and Aikido Images, and of Docker Official Images (Docker Hub,
  by the scanned build)
- The dashboard queries `pk = LATEST` for the overview, `HISTORY#<group>`
  (sort key range = time range) for the charts and the raw data of a day,
  `pk = cves_pk` for the CVEs of one scan and `LIFECYCLE#...` for how long
  CVEs stay in an image and how fast fixes reach it
- Each scan writes its CVEs to a new partition first, then its `HISTORY`
  item and overwrites its `LATEST` item, so the dashboard never shows a
  half-written scan. Then it compares the CVEs with the `LIFECYCLE`
  partition and writes only new, newly fixable and removed CVEs. A CVE
  found again starts a new lifecycle, the finished one is kept with the
  sort key `<CVE ID>#<package>#<removed_at>`
- Every upload run first adds its day to `DAYS`, after all uploads it
  writes the item again with `finished_at` (the dashboard caches the data
  until the next `finished_at`)
- `HISTORY`, `LIFECYCLE` and `DAYS` exist since the dashboard redesign -
  older scans have only `LATEST` and `CVES` items
- `LATEST` is keyed by group and vendor, not by the image name - a new
  image of the same vendor replaces the old row. Removed groups / vendors
  stay until the TTL deletes them
- Severity, package, and versions are the scanner's own values (from its
  JSON report: `trivy --format json`, `grype --by-cve -o json`,
  `wizcli scan container-image --json-output-file`,
  `aikido-local-scanner ephemeral-image-scan --result-output`), one entry
  per CVE and package - so the scanner counts are comparable
- wizcli scans only with a Wiz service account (`WIZ_CLIENT_ID` /
  `WIZ_CLIENT_SECRET`), reports all CVEs (`--by-policy-hits DISABLED`),
  uses only the built-in `Default vulnerabilities policy` (`--policies`,
  not the tenant's own policies; exit code 4 when CVEs fail it is a valid
  scan) and does not
  publish the scans to Wiz (`--no-publish`). Its `INFORMATIONAL` severity is `LOW`,
  CPE names become the product (`cpe:2.3:a:python:python` -> `python`)
  and a scan times out after 10 minutes. In CI, missing Wiz credentials
  fail the run at the end (the other scans are still uploaded)
- aikido scans only with an Aikido Local Scanner token (`AIKIDO_API_KEY`)
  and runs as Docker image (`aikidosecurity/local-scanner:latest`, pulled
  once per run) reading the pulled image via the Docker socket. It reports
  all CVEs (`--include-unfixed`), the scans are not stored in Aikido
  (`ephemeral-image-scan`) and time out after 10 minutes. Its descriptions
  (only `<CVE> in <package>`) are not stored, every CVE links to
  `https://intel.aikido.dev/cve/<ID>` (also its own `AIKIDO-...` IDs).
  Aikido uses its own package names (e.g. `libc`, where trivy and grype
  report `libc6` / `libc-bin`) - such CVEs are not merged with the other
  scanners and count as "found only by" Aikido and the others. In CI, a
  missing token fails the run at the end
- A failed pull, scanner run, or upload is skipped - the dashboard keeps
  the previous result. The other images are still scanned, the run fails
  at the end
- The vulnerability databases are updated once per run - all scans use
  them (no per-scan update), trivy scans only for vulnerabilities (no
  secret scanning)
- The full scanner reports are not stored (DynamoDB items are limited to
  400 KB)

## Local Development

### Running a scan locally

Scan all images and print a CVE summary (no AWS needed for the scan):

```bash
mise run scan
```

`scan` and `scan:upload` first run `mise run dhi:login`: dhi.io needs a
Docker Hub login, the credentials come from AWS SSM Parameter Store via
[fnox](https://fnox.jdx.dev/) (`fnox.toml`, `my-aws` profile). The
nightly workflow uses the `DOCKERHUB_CONTAINER_REGISTRY_USER` /
`DOCKERHUB_CONTAINER_REGISTRY_PASSWORD` secrets instead.

Scan and upload the results to DynamoDB (needs AWS credentials allowed to
write to the table, e.g. the `my-aws` profile):

```bash
AWS_PROFILE=my-aws mise run scan:upload
```

The scanner is the Python script `scripts/scan_and_upload.py` (run by
uv). It also reads `AWS_REGION` (default `eu-central-1`), `DYNAMODB_TABLE`
(default `container-image-scans`), and `IMAGES_FILE` (default
`images.yml`). Its tests need no Docker, scanners, or AWS:

```bash
mise run scan:test # pytest
```

### Dashboard

`web/` is a [Vite](https://vite.dev/) + [Svelte](https://svelte.dev/)
TypeScript app, installed, tested, and built with [Bun](https://bun.com/)
(`web/bunfig.toml` runs the scripts on the Bun runtime). The build bundles
the AWS SDK and produces static files in `web/dist/`, published to GitHub
Pages.

```bash
mise run web:dev   # dev server with hot reload, reads the real DynamoDB table
mise run web:test  # Vitest + Svelte Testing Library, no AWS access needed
mise run web:build # svelte-check + tsc, then build to web/dist/
```

To use [DynamoDB Local](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/DynamoDBLocal.html)
instead of AWS, set `VITE_DYNAMODB_ENDPOINT=http://localhost:8000` for
`bun run dev` / `bun run build` in `web/` (Cognito still issues the guest
credentials, DynamoDB Local accepts any).

### Available mise tasks

| Task          | Description                                        |
|---------------|----------------------------------------------------|
| `scan`        | Scan all container images, print CVE summary       |
| `scan:upload` | Scan all images and upload results to DynamoDB     |
| `scan:test`   | Run the scanner tests (pytest)                     |
| `web:install` | Install the dashboard dependencies (`bun install`) |
| `web:dev`     | Start the dashboard dev server with hot reload     |
| `web:check`   | Type-check the dashboard (`svelte-check` + `tsc`)  |
| `web:test`    | Run the dashboard tests (Vitest)                   |
| `web:build`   | Type-check and build the dashboard to `web/dist/`  |

## GitHub Actions

### Core workflows

#### Nightly Scans (`.github/workflows/nightly-scans.yml`)

- **Schedule**: every day at 00:00 UTC (or manual)
- Assumes the AWS role via OIDC (`CONTAINER_IMAGE_SCANS_AWS_ROLE_TO_ASSUME`),
  the credentials are valid 1 hour - so the run is limited to 1 hour
  (`timeout-minutes: 60`). Images not scanned in time keep their previous
  results
- Passes the `WIZ_CLIENT_ID` / `WIZ_CLIENT_SECRET` Actions secrets (Wiz
  service account) to the wizcli scans - without them wizcli is skipped
- Passes the `AIKIDO_API_KEY` Actions secret to the aikido scans
- Installs trivy, grype, wizcli, and uv via mise (uv installs Python and
  the scanner dependencies), aikido runs as Docker image
- Pulls each image, scans it with all scanners at the same time
  (`SCAN_WORKERS`), writes the results to
  DynamoDB (`mise run scan:upload`), and removes the image to free the
  runner disk (CI only)
- Writes the CVE counts of all scans and the failed images to the job
  summary (`GITHUB_STEP_SUMMARY`)

#### Scanner Tests (`.github/workflows/scanner-tests.yml`)

- **Trigger**: push to any branch except `main` touching the scanner
  (`scripts/**`, `tests/**`, `pyproject.toml`, `uv.lock`), `images.yml`,
  or `mise.toml`, or manual
- Runs the scanner tests (`mise run scan:test`). Not a required check - do
  not merge a red run

#### Deploy Web (`.github/workflows/deploy-web.yml`)

- **Trigger**: push to `main` touching `web/**` or `mise.toml`, or manual
- Installs Bun via mise, type-checks and builds the dashboard
  (`mise run web:build`), and publishes `web/dist/` to the `gh-pages`
  branch (GitHub Pages). The tests already ran on the branch (Web Tests)

#### Web Tests (`.github/workflows/web-tests.yml`)

- **Trigger**: push to any branch except `main` touching `web/**` or
  `mise.toml` (pull request and Renovate branches), or manual. Not a
  required check - do not merge a red run
- Runs the tests (`mise run web:test`), the type check and the build
  (`mise run web:build`)

### CI / quality workflows

| Workflow        | File               | Trigger                     |
|-----------------|--------------------|-----------------------------|
| MegaLinter      | `mega-linter.yml`  | Push to non-main branches   |
| CodeQL          | `codeql.yml`       | Push to `main`, PRs, weekly |
| OSSF Scorecards | `scorecards.yml`   | Push to `main`, weekly      |
| Commit Check    | `commit-check.yml` | PRs to `main`               |

### Automation workflows

| Workflow              | File                        | Trigger                         |
|-----------------------|-----------------------------|---------------------------------|
| Release Please        | `release-please.yml`        | Push to `main`                  |
| Stale Issues/PRs      | `stale.yml`                 | Daily                           |
| PR Size Labeler       | `pr-size-labeler.yml`       | Pull requests                   |
| PR Slack Notification | `pr-slack-notification.yml` | PR events (open, review, close) |

## Project Structure

```text
container-image-scans/
├── .github/
│   └── workflows/
│       ├── codeql.yml                # CodeQL security analysis
│       ├── commit-check.yml          # Commit message validation
│       ├── deploy-web.yml            # Deploy dashboard to GH Pages
│       ├── mega-linter.yml           # Comprehensive linting + security
│       ├── nightly-scans.yml         # Nightly trivy + grype + wizcli + aikido scans
│       ├── pr-size-labeler.yml       # Auto-label PRs by size
│       ├── pr-slack-notification.yml # Slack notifications for PRs
│       ├── release-please.yml        # Automated releases
│       ├── scorecards.yml            # OSSF Scorecard analysis
│       ├── stale.yml                 # Close stale issues/PRs
│       ├── scanner-tests.yml         # Test the scanner on push
│       └── web-tests.yml             # Test + build the dashboard on push
├── scripts/
│   ├── install-agent-skills.sh       # Install agent skills to .agents/skills
│   └── scan_and_upload.py            # Scan images & upload to DynamoDB
├── tests/
│   └── test_scan_and_upload.py       # Scanner tests (fake scanners / table)
├── web/                              # Dashboard (Vite + Svelte, GitHub Pages)
│   ├── src/
│   │   ├── components/               # Views (Overview, Compare, Image, Scanners, Raw data), charts
│   │   ├── lib/data.ts               # Pure data helpers (merging, statistics, routes)
│   │   ├── lib/data.test.ts          # Tests: data helpers
│   │   ├── lib/dynamodb.ts           # Cognito guest + DynamoDB queries (browser cache), types
│   │   ├── lib/dynamodb.test.ts      # Tests: paged Query, cache (fake AWS client)
│   │   ├── App.svelte                # Header, tabs, routing (#/<tab>/<group>/<vendor>)
│   │   ├── App.test.ts               # Tests: rendering, routing, filters, safety
│   │   ├── app.css                   # Global styles (dark theme)
│   │   ├── main.ts                   # Mounts the app
│   │   └── test-setup.ts             # Vitest setup (DOM matchers)
│   ├── index.html                    # Vite entry page
│   ├── bun.lock                      # Locked dependency versions (Bun)
│   ├── bunfig.toml                   # Bun config: scripts run on Bun, not Node.js
│   ├── package.json                  # Dependencies + scripts
│   ├── svelte.config.js
│   ├── tsconfig*.json
│   └── vite.config.ts                # Vite + Vitest configuration
├── .checkov.yml                      # Checkov skip-check config
├── .gitignore
├── .mega-linter.yml                  # MegaLinter configuration
├── .rumdl.toml                       # rumdl markdown linter config
├── AGENTS.md                         # AI agent coding guidelines
├── images.yml                        # Container images to scan
├── LICENSE
├── lychee.toml                       # Link checker configuration
├── mise.toml                         # mise tool versions + tasks
├── pyproject.toml                    # Scanner dependencies + linter config
├── .python-version                   # Python version for uv
├── README.md
├── SECURITY.md                       # Security policy
└── uv.lock                           # Locked scanner dependency versions
```
