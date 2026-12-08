-- Stage 9: one-time PostgreSQL setup for CloudTrace.
-- Run as the "postgres" superuser, for example from PowerShell:
--   & "C:\Program Files\PostgreSQL\16\bin\psql.exe" -U postgres -f scripts\setup-postgres.sql
-- Change the password below before running it, and use the same value for CLOUDTRACE_DB_PASSWORD.
-- CloudTrace creates its own tables on first start (spring.jpa.hibernate.ddl-auto=update).

CREATE USER cloudtrace WITH PASSWORD 'change-me';
CREATE DATABASE cloudtrace OWNER cloudtrace;
