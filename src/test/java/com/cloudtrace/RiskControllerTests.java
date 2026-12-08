package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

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
class RiskControllerTests {

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-risk-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private JsonNode getJson(String url, Object... vars) throws Exception {
        return objectMapper.readTree(mockMvc.perform(get(url, vars)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
    }

    private long newCase() throws Exception {
        return objectMapper.readTree(mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"Risk\",\"investigator\":\"Tester\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("id").asLong();
    }

    @Test
    void datasetRiskAndVerifiedMitre() throws Exception {
        long caseId = newCase();
        byte[] dataset = Files.readAllBytes(Path.of("dataset", "credential-compromise.json"));
        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "credential-compromise.json", "application/json", dataset)))
                .andExpect(status().isCreated());
        mockMvc.perform(post("/api/cases/{id}/analyze", caseId)).andExpect(status().isOk());

        JsonNode risk = getJson("/api/cases/{id}/risk", caseId);
        assertThat(risk.get("riskScore").asInt()).isEqualTo(100);
        assertThat(risk.get("riskLevel").asText()).isEqualTo("CRITICAL");
        assertThat(risk.get("basis").asText()).startsWith("Highest score: incident INC-");
        assertThat(risk.at("/incidents/0/riskScore").asInt()).isEqualTo(100);
        assertThat(risk.at("/findingRiskLevelCounts/MEDIUM").asInt()).isEqualTo(2);
        assertThat(risk.at("/findingRiskLevelCounts/HIGH").asInt()).isEqualTo(3);
        assertThat(risk.at("/findingRiskLevelCounts/CRITICAL").asInt()).isEqualTo(1);

        List<Integer> scores = new ArrayList<>();
        risk.get("findings").forEach(f -> scores.add(f.get("riskScore").asInt()));
        assertThat(scores).containsExactly(95, 75, 65, 65, 50, 40);
        // The admin decoy's access key is not part of the incident, so it scores lower than the attacker's.
        JsonNode decoy = risk.get("findings").get(5);
        assertThat(decoy.get("principal").asText()).isEqualTo("admin-jane");
        assertThat(decoy.get("partOfIncident").asBoolean()).isFalse();

        List<String> tactics = new ArrayList<>();
        risk.get("tacticCoverage").forEach(t -> tactics.add(t.get("tactic").asText()));
        assertThat(tactics).containsExactly("Persistence", "Privilege Escalation", "Defense Impairment", "Collection");

        JsonNode findings = getJson("/api/cases/{id}/findings", caseId);
        findings.forEach(f -> {
            assertThat(f.get("mitreStatus").asText()).startsWith("VERIFIED");
            assertThat(f.get("mitreTechnique").asText()).isNotEqualTo("TO_VERIFY");
            assertThat(f.get("mitreTactics")).isNotEmpty();
        });

        JsonNode incident = getJson("/api/cases/{id}/incidents", caseId).get(0);
        assertThat(incident.get("riskLevel").asText()).isEqualTo("CRITICAL");
        assertThat(incident.get("tactics").toString())
                .isEqualTo("[\"Persistence\",\"Privilege Escalation\",\"Defense Impairment\"]");

        JsonNode summary = getJson("/api/cases/{id}/summary", caseId);
        assertThat(summary.get("caseRiskScore").asInt()).isEqualTo(100);
        assertThat(summary.get("caseRiskLevel").asText()).isEqualTo("CRITICAL");
        assertThat(summary.get("tacticsObserved")).hasSize(4);
    }

    @Test
    void mappingEndpointEmptyCaseAndUnknownCase() throws Exception {
        JsonNode mapping = getJson("/api/mitre/mapping");
        assertThat(mapping.get("attackVersion").asText()).isEqualTo("ATT&CK Enterprise v20");
        assertThat(mapping.get("rules")).hasSize(7);
        assertThat(mapping.at("/rules/6/ruleId").asText()).isEqualTo("CT-R005");
        assertThat(mapping.at("/rules/6/technique/id").asText()).isEqualTo("T1685.002");

        JsonNode empty = getJson("/api/cases/{id}/risk", newCase());
        assertThat(empty.get("riskScore").asInt()).isZero();
        assertThat(empty.get("riskLevel").asText()).isEqualTo("LOW");
        assertThat(empty.get("basis").asText()).startsWith("No findings yet");

        mockMvc.perform(get("/api/cases/{id}/risk", 9999)).andExpect(status().isNotFound());
    }
}
