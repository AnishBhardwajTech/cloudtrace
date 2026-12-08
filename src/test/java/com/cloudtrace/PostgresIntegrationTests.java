package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Full upload, analyze and summary flow on a real PostgreSQL database. Runs only when
 * CLOUDTRACE_TEST_PG_URL is set (plus CLOUDTRACE_TEST_PG_USER and CLOUDTRACE_TEST_PG_PASSWORD);
 * otherwise it is reported as skipped. Use an empty database: tables are dropped afterwards.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("postgres")
@EnabledIfEnvironmentVariable(named = "CLOUDTRACE_TEST_PG_URL", matches = ".+")
class PostgresIntegrationTests {

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> System.getenv("CLOUDTRACE_TEST_PG_URL"));
        registry.add("spring.datasource.username", () -> System.getenv("CLOUDTRACE_TEST_PG_USER"));
        registry.add("spring.datasource.password", () -> System.getenv("CLOUDTRACE_TEST_PG_PASSWORD"));
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "create-drop");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private JsonNode json(String body) throws Exception {
        return objectMapper.readTree(body);
    }

    @Test
    void fullFlowRunsOnPostgres() throws Exception {
        JsonNode health = json(mockMvc.perform(get("/api/health")).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        assertThat(health.get("databaseProduct").asText()).isEqualTo("PostgreSQL");

        long caseId = json(mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"Postgres\",\"investigator\":\"Tester\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("id").asLong();
        byte[] dataset = Files.readAllBytes(Path.of("dataset", "credential-compromise.json"));
        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "credential-compromise.json", "application/json", dataset)))
                .andExpect(status().isCreated());

        JsonNode analysis = json(mockMvc.perform(post("/api/cases/{id}/analyze", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        assertThat(analysis.get("findingsCreated").asInt()).isEqualTo(6);
        assertThat(analysis.get("incidentsCreated").asInt()).isEqualTo(1);

        JsonNode events = json(mockMvc.perform(get("/api/cases/{id}/events", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        assertThat(events).hasSize(50);

        // Raw request parameters are stored inline as text, not as PostgreSQL large objects.
        String columnType = jdbcTemplate.queryForObject(
                "select data_type from information_schema.columns"
                        + " where table_name = 'cloud_event' and column_name = 'request_parameters'", String.class);
        assertThat(columnType).isEqualTo("text");
        Integer largeObjects = jdbcTemplate.queryForObject("select count(*) from pg_largeobject_metadata", Integer.class);
        assertThat(largeObjects).isZero();
    }
}
