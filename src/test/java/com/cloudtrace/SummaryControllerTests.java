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
class SummaryControllerTests {

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-summary-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private JsonNode json(String body) throws Exception {
        return objectMapper.readTree(body);
    }

    private JsonNode summary(long caseId) throws Exception {
        return json(mockMvc.perform(get("/api/cases/{id}/summary", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
    }

    @Test
    void summaryBeforeAndAfterAnalysis() throws Exception {
        long caseId = json(mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"Summary\",\"investigator\":\"Tester\",\"suspectedUser\":\"victim-user\"}"))
                .andReturn().getResponse().getContentAsString()).get("id").asLong();
        byte[] dataset = Files.readAllBytes(Path.of("dataset", "credential-compromise.json"));
        long evidenceId = json(mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "credential-compromise.json", "application/json", dataset)))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("id").asLong();

        // Before analysis: evidence and events are counted, nothing suspicious yet.
        JsonNode before = summary(caseId);
        assertThat(before.get("caseNumber").asText()).startsWith("CASE-");
        assertThat(before.get("evidenceCount").asInt()).isEqualTo(1);
        assertThat(before.at("/integrityStatusCounts/PRESERVED").asInt()).isEqualTo(1);
        assertThat(before.get("eventCount").asInt()).isEqualTo(50);
        assertThat(before.get("suspiciousEventCount").asInt()).isZero();
        assertThat(before.get("findingCount").asInt()).isZero();
        assertThat(before.get("incidentCount").asInt()).isZero();
        assertThat(before.get("suspectedPrincipal").isNull()).isTrue();
        assertThat(before.get("reportedSuspectedUser").asText()).isEqualTo("victim-user");

        mockMvc.perform(post("/api/cases/{id}/analyze", caseId)).andExpect(status().isOk());
        mockMvc.perform(post("/api/evidence/{id}/verify", evidenceId)).andExpect(status().isOk());

        JsonNode after = summary(caseId);
        assertThat(after.at("/integrityStatusCounts/VERIFIED").asInt()).isEqualTo(1);
        assertThat(after.at("/integrityStatusCounts/PRESERVED").asInt()).isZero();
        assertThat(after.get("eventCount").asInt()).isEqualTo(50);
        assertThat(after.get("suspiciousEventCount").asInt()).isEqualTo(6);
        assertThat(after.get("findingCount").asInt()).isEqualTo(6);
        assertThat(after.at("/findingSeverityBreakdown/MEDIUM").asInt()).isEqualTo(2);
        assertThat(after.at("/findingSeverityBreakdown/HIGH").asInt()).isEqualTo(3);
        assertThat(after.at("/findingSeverityBreakdown/CRITICAL").asInt()).isEqualTo(1);
        assertThat(after.get("suspectedPrincipal").asText()).isEqualTo("victim-user");
        assertThat(after.get("suspectedPrincipalBasis").asText()).startsWith("Principal of incident INC-");
        List<String> services = new ArrayList<>();
        after.get("affectedServices").forEach(s -> services.add(s.asText()));
        assertThat(services).containsExactly("CloudTrail", "EC2", "IAM", "S3");
        assertThat(after.get("incidentCount").asInt()).isEqualTo(1);
        assertThat(after.at("/incidents/0/severity").asText()).isEqualTo("CRITICAL");
        assertThat(after.at("/incidents/0/linkedFindings")).hasSize(3);
    }

    @Test
    void unknownCaseReturns404() throws Exception {
        mockMvc.perform(get("/api/cases/{id}/summary", 99999)).andExpect(status().isNotFound());
    }
}
