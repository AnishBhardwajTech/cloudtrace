# CloudTrace

Post-incident forensics for AWS. CloudTrace takes CloudTrail and VPC Flow Log evidence, preserves it with a SHA-256 hash, builds one timeline, runs detection and correlation rules, scores risk, maps findings to MITRE ATT&CK and produces a PDF report.

B.Tech CSE major project, UPES. Java 17, Spring Boot 3.5, JPA, H2 or PostgreSQL.

> The dataset in `dataset/` is synthetic (CloudTrail-compatible JSON and VPC Flow Log format). Live AWS acquisition (Stage 13) is off by default and was tested only against a local fake endpoint.

## Run it

| How | Command (from this folder) | Database |
|---|---|---|
| Development | `.\mvnw.cmd spring-boot:run` | H2 file in `data\` |
| Runnable jar | `.\mvnw.cmd clean package` then `java -jar target\cloudtrace-0.1.0.jar --spring.profiles.active=prod` | H2 file in `data\` |
| Docker Compose | copy `.env.example` to `.env`, set the password, then `docker compose up -d --build` | PostgreSQL 16 container |

Then open **http://localhost:8080/** for the dashboard, or use the Postman collection in `postman/`.

Run the tests with `.\mvnw.cmd clean test`.

## REST API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | server and database status |
| POST, GET | `/api/cases` | create a case, list cases |
| GET | `/api/cases/{caseId}` | one case |
| POST, GET | `/api/cases/{caseId}/evidence` | upload evidence (`.json` CloudTrail, `.log`/`.txt` VPC Flow Logs), list it |
| POST | `/api/evidence/{evidenceId}/verify` | re-hash stored evidence (VERIFIED or TAMPERED) |
| GET | `/api/cases/{caseId}/events`, `/timeline` | normalized events, chronological timeline |
| POST | `/api/cases/{caseId}/analyze` | run detection and correlation |
| GET | `/api/cases/{caseId}/findings`, `/incidents`, `/summary`, `/risk` | results |
| GET | `/api/cases/{caseId}/report.pdf` | PDF report (SHA-256 in the `X-Report-SHA256` header) |
| GET | `/api/mitre/mapping` | rule to ATT&CK technique mapping |
| GET | `/api/aws/status` | live acquisition settings |
| POST | `/api/cases/{caseId}/acquisitions/cloudtrail` | acquire from CloudTrail LookupEvents (disabled by default) |

## Configuration

Profiles: none (H2, development), `postgres` (PostgreSQL), `prod` (production settings, combine with `postgres` if needed).
Secrets are never stored in the project: the PostgreSQL password comes from `CLOUDTRACE_DB_PASSWORD`, and AWS credentials from an AWS profile.

| Variable | Default | Used by |
|---|---|---|
| `CLOUDTRACE_DB_URL` | `jdbc:postgresql://localhost:5432/cloudtrace` | `postgres` |
| `CLOUDTRACE_DB_USER` | `cloudtrace` | `postgres` |
| `CLOUDTRACE_DB_PASSWORD` | none | `postgres`, Docker Compose |
| `CLOUDTRACE_BIND_ADDRESS` | `127.0.0.1` | `prod` |
| `CLOUDTRACE_PORT` | `8080` | `prod`, Docker Compose |
| `CLOUDTRACE_EVIDENCE_STORE` | `./evidence-store` | `prod` |
| `CLOUDTRACE_LOG_DIR` | `./logs` | `prod` |

## Security note

CloudTrace has no login yet. It is meant to run on the investigator's own PC: the `prod` profile and Docker Compose only accept connections from this PC (127.0.0.1). Don't expose it to a network without adding authentication and HTTPS first.

## Project layout

```
src/main/java/com/cloudtrace/   controllers, services, detection, correlation, risk, report, aws
src/main/resources/static/      web dashboard (plain HTML, CSS, JavaScript)
dataset/                        synthetic evidence and ground truth
postman/                        Postman collection
scripts/                        PostgreSQL setup, AWS read-only policy, PowerShell workflow
Dockerfile, docker-compose.yml  deployment
```
