# CloudTrace deployment (Docker + PostgreSQL)

This page describes how CloudTrace runs with PostgreSQL in Docker, and how the deployment was tested.

## Databases

CloudTrace supports two SQL databases, chosen with a Spring profile:

| Database | Profile | Where the data lives | Use it for |
|---|---|---|---|
| H2 (embedded) | none (default) | `data\cloudtrace.mv.db` | Development with `.\mvnw.cmd spring-boot:run` |
| PostgreSQL 16 | `postgres` | PostgreSQL server or the `pgdata` Docker volume | Deployment |

Tables are created from the JPA entities on first start (`spring.jpa.hibernate.ddl-auto=update`), so no schema script is needed.
`scripts/setup-postgres.sql` is only for a PostgreSQL server installed directly on Windows (it creates the `cloudtrace` user and database).

## Architecture

```mermaid
flowchart LR
    P[Postman] --> A
    W[Workflow script] --> A
    B[Browser dashboard] --> A
    subgraph DC[Docker Compose]
        A["CloudTrace app<br/>Spring Boot, port 8080"] --> D["PostgreSQL 16<br/>cloudtrace database"]
        A --> E[("evidence volume")]
        D --> G[("pgdata volume")]
    end
```

The dashboard and API are published on `127.0.0.1:8080` only, so other machines on the network cannot reach them.
Live AWS acquisition is disabled by default (`cloudtrace.aws.acquisition.enabled=false`).

## Investigation pipeline

```mermaid
flowchart LR
    U["Upload<br/>CloudTrail, VPC Flow Logs"] --> H["Hash + preserve<br/>SHA-256"]
    H --> N["Normalize<br/>one event format"]
    N --> T["Timeline<br/>time-ordered"]
    T --> DT["Detect<br/>7 rules"]
    DT --> C["Correlate<br/>incidents"]
    C --> R["Risk + MITRE ATT&CK"]
    R --> PDF["PDF report<br/>with SHA-256"]
```

## Deploy with Docker

Requirements: Docker Desktop (WSL 2 backend).

1. Copy `.env.example` to `.env` and set `CLOUDTRACE_DB_PASSWORD`. Never commit `.env`.
2. From the project folder, build and start:
   ```powershell
   docker compose up -d --build
   ```
3. Check both containers are healthy:
   ```powershell
   docker compose ps
   ```
4. Open http://localhost:8080/ or call `GET /api/health`. It should report `"databaseProduct":"PostgreSQL"`.

Everyday commands:

| Command | Effect |
|---|---|
| `docker compose stop` | Stop the containers, keep all data |
| `docker compose start` | Start them again |
| `docker compose down` | Remove the containers, keep the data volumes |
| `docker compose logs -f app` | Follow the application log |

Don't run `.\mvnw.cmd spring-boot:run` while the Docker deployment is up: both use port 8080.

## Testing with Postman

Import `postman/CloudTrace.postman_collection.json` into Postman Desktop.
Request 02 uploads `dataset/credential-compromise.json` with a relative path, so set Postman's working directory
(Settings > General > Working directory) to the project folder before using the Collection Runner.

Run order: folder 1, then folder 3 on the same case. Folder 2 needs a manual edit of the stored evidence file
between its two requests. Folder 4 passes with live acquisition disabled (request 41 returns 503).

## Test results (8 December 2026, Docker + PostgreSQL 16)

| Test | Result |
|---|---|
| `scripts/run-cloudtrace-workflow.ps1` | WORKFLOW PASSED (old optional `/detections` step skipped, HTTP 404) |
| Postman folder 1, Automated flow | 36 / 36 passed |
| Postman folder 2, Tamper demo | 4 / 4 passed (TAMPERED after a 1-byte change, VERIFIED after restore) |
| Postman folder 3, Network evidence | 9 / 9 passed (78 events, 8 findings, 2 incidents) |
| Postman folder 4, Live AWS acquisition | 4 / 4 passed (read-only status, acquisition disabled) |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Database may be already in use ... cloudtrace.mv.db` | Another copy of the app is already running on H2. Stop it (Ctrl+C) before starting a new one. |
| `docker-credential-desktop: executable file not found` | The terminal was opened before Docker was installed. Open a new terminal. |
| Postman runner returns 415 on request 02 | The evidence file is outside Postman's working directory. Set it to the project folder. |
