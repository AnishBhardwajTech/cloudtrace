package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
class AnalysisControllerTests {

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-analysis-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private JsonNode json(String body) throws Exception {
        return objectMapper.readTree(body);
    }

    private long caseWithDataset() throws Exception {
        long caseId = json(mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"Test\",\"investigator\":\"Tester\"}"))
                .andReturn().getResponse().getContentAsString()).get("id").asLong();
        byte[] dataset = Files.readAllBytes(Path.of("dataset", "credential-compromise.json"));
        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "credential-compromise.json", "application/json", dataset)))
                .andExpect(status().isCreated());
        return caseId;
    }

    private JsonNode analyze(long caseId) throws Exception {
        return json(mockMvc.perform(post("/api/cases/{id}/analyze", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
    }

    private JsonNode findings(long caseId) throws Exception {
        return json(mockMvc.perform(get("/api/cases/{id}/findings", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
    }

    @Test
    void datasetProducesExpectedFindingsWithProvenance() throws Exception {
        long caseId = caseWithDataset();

        JsonNode result = analyze(caseId);
        assertThat(result.get("eventsAnalyzed").asInt()).isEqualTo(50);
        assertThat(result.get("findingsCreated").asInt()).isEqualTo(6);
        assertThat(result.at("/severityBreakdown/MEDIUM").asInt()).isEqualTo(2);
        assertThat(result.at("/severityBreakdown/HIGH").asInt()).isEqualTo(3);
        assertThat(result.at("/severityBreakdown/CRITICAL").asInt()).isEqualTo(1);
        assertThat(result.get("incidentsCreated").asInt()).isEqualTo(1);

        JsonNode findings = findings(caseId);
        Map<String, Integer> perRule = new HashMap<>();
        for (JsonNode f : findings) {
            perRule.merge(f.get("ruleId").asText(), 1, Integer::sum);
            assertThat(f.get("eventId").isNumber()).isTrue();
            assertThat(f.get("evidenceNumber").asText()).startsWith("EVD-");
            assertThat(f.get("evidenceSha256").asText()).hasSize(64);
            assertThat(f.get("reason").asText()).isNotBlank();
        }
        assertThat(perRule).containsExactlyInAnyOrderEntriesOf(
                Map.of("CT-R001", 2, "CT-R002", 1, "CT-R003", 1, "CT-R004", 1, "CT-R005", 1));

        // Decoys: admin-jane only triggers CT-R001 (CreateAccessKey), never CT-R002 (ReadOnlyAccess).
        for (JsonNode f : findings) {
            if ("admin-jane".equals(f.get("principal").asText())) {
                assertThat(f.get("ruleId").asText()).isEqualTo("CT-R001");
            }
        }
        // Findings are returned in chronological order; CT-R005 is last at 10:25 for victim-user.
        JsonNode r005 = null;
        for (JsonNode f : findings) {
            if ("CT-R005".equals(f.get("ruleId").asText())) {
                r005 = f;
            }
        }
        assertThat(r005.get("timestamp").asText()).isEqualTo("2026-10-10T10:25:00Z");
        assertThat(r005.get("severity").asText()).isEqualTo("CRITICAL");
        assertThat(r005.get("principal").asText()).isEqualTo("victim-user");
    }

    private JsonNode incidents(long caseId) throws Exception {
        return json(mockMvc.perform(get("/api/cases/{id}/incidents", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
    }

    @Test
    void correlationCreatesOneIncidentForVictimUserOnly() throws Exception {
        long caseId = caseWithDataset();
        analyze(caseId);

        JsonNode incidents = incidents(caseId);
        assertThat(incidents).hasSize(1);
        JsonNode incident = incidents.get(0);
        assertThat(incident.get("incidentNumber").asText()).startsWith("INC-");
        assertThat(incident.get("classification").asText()).isEqualTo("Possible AWS Account Compromise");
        assertThat(incident.get("severity").asText()).isEqualTo("CRITICAL");
        assertThat(incident.get("confidence").asText()).isEqualTo("HIGH");
        assertThat(incident.get("principal").asText()).isEqualTo("victim-user");
        assertThat(incident.get("status").asText()).startsWith("PROBABLE");
        assertThat(incident.get("firstEventAt").asText()).isEqualTo("2026-10-10T10:04:00Z");
        assertThat(incident.get("lastEventAt").asText()).isEqualTo("2026-10-10T10:25:00Z");
        assertThat(incident.get("reason").asText()).contains("does not prove malicious intent");

        JsonNode linked = incident.get("linkedFindings");
        assertThat(linked).hasSize(3);
        assertThat(linked.get(0).get("ruleId").asText()).isEqualTo("CT-R001");
        assertThat(linked.get(1).get("ruleId").asText()).isEqualTo("CT-R002");
        assertThat(linked.get(2).get("ruleId").asText()).isEqualTo("CT-R005");
        for (JsonNode l : linked) {
            assertThat(l.get("evidenceSha256").asText()).hasSize(64);
            assertThat(l.get("eventId").isNumber()).isTrue();
        }

        // Findings point back to the incident; the decoy and the context findings (R003, R004) do not.
        long incidentId = incident.get("id").asLong();
        for (JsonNode f : findings(caseId)) {
            String ruleId = f.get("ruleId").asText();
            boolean shouldLink = "victim-user".equals(f.get("principal").asText())
                    && (ruleId.equals("CT-R001") || ruleId.equals("CT-R002") || ruleId.equals("CT-R005"));
            if (shouldLink) {
                assertThat(f.get("incidentId").asLong()).isEqualTo(incidentId);
            } else {
                assertThat(f.get("incidentId").isNull()).as("finding %s of %s", ruleId,
                        f.get("principal").asText()).isTrue();
            }
        }
    }

    @Test
    void reanalysisIsIdempotent() throws Exception {
        long caseId = caseWithDataset();
        analyze(caseId);
        analyze(caseId);
        JsonNode third = analyze(caseId);

        assertThat(third.get("findingsCreated").asInt()).isEqualTo(6);
        assertThat(findings(caseId)).hasSize(6);
        assertThat(third.get("incidentsCreated").asInt()).isEqualTo(1);
        assertThat(incidents(caseId)).hasSize(1);
        JsonNode events = json(mockMvc.perform(get("/api/cases/{id}/events", caseId))
                .andReturn().getResponse().getContentAsString());
        assertThat(events).hasSize(50);
    }

    @Test
    void unknownCaseReturns404() throws Exception {
        mockMvc.perform(post("/api/cases/{id}/analyze", 99999)).andExpect(status().isNotFound());
        mockMvc.perform(get("/api/cases/{id}/findings", 99999)).andExpect(status().isNotFound());
        mockMvc.perform(get("/api/cases/{id}/incidents", 99999)).andExpect(status().isNotFound());
    }
}
