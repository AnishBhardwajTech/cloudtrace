package com.cloudtrace.controller;

import java.sql.Connection;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.sql.DataSource;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Simple setup check: confirms the application is running and the database (H2 by default,
 * PostgreSQL with the "postgres" profile) is reachable, and names which one is in use.
 */
@RestController
@RequestMapping("/api")
public class HealthController {

    private final DataSource dataSource;

    public HealthController(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        boolean databaseUp;
        String databaseProduct = "UNKNOWN";
        try (Connection connection = dataSource.getConnection()) {
            databaseUp = connection.isValid(2);
            databaseProduct = connection.getMetaData().getDatabaseProductName();
        } catch (Exception ex) {
            databaseUp = false;
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", databaseUp ? "UP" : "DEGRADED");
        body.put("application", "CloudTrace");
        body.put("database", databaseUp ? "UP" : "DOWN");
        body.put("databaseProduct", databaseProduct);
        body.put("timestamp", Instant.now().toString());

        HttpStatus status = databaseUp ? HttpStatus.OK : HttpStatus.SERVICE_UNAVAILABLE;
        return ResponseEntity.status(status).body(body);
    }
}
