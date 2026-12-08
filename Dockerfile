# Stage 16: CloudTrace container image.
# Build:  docker build -t cloudtrace:0.1.0 .
# The first stage compiles the jar with the Maven wrapper; the second runs it on a Java 17 runtime only.

FROM eclipse-temurin:17-jdk AS build
WORKDIR /src
COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
RUN sh ./mvnw -B -q dependency:go-offline
COPY src/ src/
RUN sh ./mvnw -B -q -DskipTests package

FROM eclipse-temurin:17-jre
WORKDIR /app
RUN groupadd --system cloudtrace && useradd --system --gid cloudtrace --home-dir /app cloudtrace \
    && mkdir -p /app/evidence-store /app/data /app/logs \
    && chown -R cloudtrace:cloudtrace /app
COPY --from=build /src/target/cloudtrace-0.1.0.jar /app/cloudtrace.jar
USER cloudtrace

ENV SPRING_PROFILES_ACTIVE=prod \
    CLOUDTRACE_BIND_ADDRESS=0.0.0.0 \
    CLOUDTRACE_EVIDENCE_STORE=/app/evidence-store \
    CLOUDTRACE_LOG_DIR=/app/logs
EXPOSE 8080
VOLUME ["/app/evidence-store", "/app/data", "/app/logs"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=5 \
    CMD curl -fs http://localhost:8080/api/health || exit 1
ENTRYPOINT ["java", "-jar", "/app/cloudtrace.jar"]
