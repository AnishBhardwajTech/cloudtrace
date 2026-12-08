package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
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

/**
 * Stage 11: VPC Flow Log evidence end to end, alone and together with the CloudTrail dataset.
 */
@SpringBootTest
@AutoConfigureMockMvc
class NetworkEvidenceTests {

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-network-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private JsonNode json(String body) throws Exception {
        return objectMapper.readTree(body);
    }

    private long newCase() throws Exception {
        return json(mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"Network\",\"investigator\":\"Tester\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("id").asLong();
    }

    private JsonNode upload(long caseId, String name, byte[] content, int expectedStatus) throws Exception {
        return json(mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", name, "text/plain", content)))
                .andExpect(status().is(expectedStatus)).andReturn().getResponse().getContentAsString());
    }

    @Test
    void flowLogUploadIsPreservedAndParsed() throws Exception {
        long caseId = newCase();
        byte[] flowLog = Files.readAllBytes(Path.of("dataset", "vpc-flow-logs.log"));
        JsonNode evidence = upload(caseId, "vpc-flow-logs.log", flowLog, 201);
        assertThat(evidence.get("evidenceType").asText()).isEqualTo("VPC_FLOW_LOG");
        assertThat(evidence.get("storedAs").asText()).endsWith(".log");
        assertThat(evidence.get("sha256").asText()).hasSize(64);
        assertThat(evidence.at("/parsing/recordsReceived").asInt()).isEqualTo(28);
        assertThat(evidence.at("/parsing/recordsParsed").asInt()).isEqualTo(28);
        assertThat(evidence.at("/parsing/recordsFailed").asInt()).isZero();

        mockMvc.perform(post("/api/evidence/{id}/verify", evidence.get("id").asLong())).andExpect(status().isOk());

        JsonNode events = json(mockMvc.perform(get("/api/cases/{id}/timeline", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        assertThat(events).hasSize(28);
        JsonNode ssh = null;
        for (JsonNode e : events) {
            if ("203.0.113.50".equals(e.get("sourceIp").asText()) && e.at("/requestParameters/dstport").asInt() == 22) {
                ssh = e;
            }
        }
        assertThat(ssh).isNotNull();
        assertThat(ssh.get("sourceType").asText()).isEqualTo("VPC_FLOW_LOGS");
        assertThat(ssh.get("service").asText()).isEqualTo("VPC");
        assertThat(ssh.get("action").asText()).isEqualTo("ACCEPT");
        assertThat(ssh.get("timestamp").asText()).isEqualTo("2026-10-10T10:14:00Z");
        assertThat(ssh.get("rawEventIndex").asInt()).isEqualTo(1);   // line 2 of the file
    }

    @Test
    void malformedLinesAreCountedAndNonFlowFilesRejected() throws Exception {
        long caseId = newCase();
        String mixed = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes "
                + "start end action log-status\n"
                + "2 111122223333 eni-1 203.0.113.50 10.0.1.25 51514 22 6 45 9800 1791627240 1791627300 ACCEPT OK\n"
                + "2 111122223333 eni-1 - - - - - - - 1791627240 1791627300 - NODATA\n"
                + "this is not a flow record\n";
        JsonNode evidence = upload(caseId, "mixed.txt", mixed.getBytes(StandardCharsets.UTF_8), 201);
        assertThat(evidence.at("/parsing/recordsReceived").asInt()).isEqualTo(3);
        assertThat(evidence.at("/parsing/recordsParsed").asInt()).isEqualTo(1);
        assertThat(evidence.at("/parsing/recordsFailed").asInt()).isEqualTo(2);

        upload(caseId, "notes.log", "hello world\n".getBytes(StandardCharsets.UTF_8), 422);
        upload(caseId, "capture.pcap", new byte[] {1, 2, 3}, 415);
    }

    @Test
    void cloudTrailPlusFlowLogsGiveTheNetworkIncident() throws Exception {
        long caseId = newCase();
        upload(caseId, "credential-compromise.json",
                Files.readAllBytes(Path.of("dataset", "credential-compromise.json")), 201);
        upload(caseId, "vpc-flow-logs.log", Files.readAllBytes(Path.of("dataset", "vpc-flow-logs.log")), 201);

        JsonNode analysis = json(mockMvc.perform(post("/api/cases/{id}/analyze", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        assertThat(analysis.get("eventsAnalyzed").asInt()).isEqualTo(78);
        assertThat(analysis.get("findingsCreated").asInt()).isEqualTo(8);
        assertThat(analysis.get("incidentsCreated").asInt()).isEqualTo(2);

        JsonNode incidents = json(mockMvc.perform(get("/api/cases/{id}/incidents", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        assertThat(incidents.get(0).get("classification").asText()).isEqualTo("Possible AWS Account Compromise");
        JsonNode network = incidents.get(1);
        assertThat(network.get("classification").asText()).isEqualTo("Exposed SSH Accessed from the Internet");
        assertThat(network.get("severity").asText()).isEqualTo("CRITICAL");
        assertThat(network.get("confidence").asText()).isEqualTo("HIGH");
        assertThat(network.get("principal").asText()).isEqualTo("victim-user");
        List<String> rules = new ArrayList<>();
        network.get("linkedFindings").forEach(f -> rules.add(f.get("ruleId").asText()));
        assertThat(rules).containsExactly("CT-R003", "CT-N001", "CT-N002");
        // 75 (highest linked) + 5 (HIGH confidence) + 3 x 3 (4 tactics) = 89
        assertThat(network.get("riskScore").asInt()).isEqualTo(89);
        assertThat(network.get("tactics").toString())
                .isEqualTo("[\"Initial Access\",\"Persistence\",\"Defense Impairment\",\"Exfiltration\"]");

        JsonNode summary = json(mockMvc.perform(get("/api/cases/{id}/summary", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        assertThat(summary.get("evidenceCount").asInt()).isEqualTo(2);
        assertThat(summary.get("findingCount").asInt()).isEqualTo(8);
        assertThat(summary.get("suspectedPrincipal").asText()).isEqualTo("victim-user");
        assertThat(summary.get("affectedServices").toString())
                .isEqualTo("[\"CloudTrail\",\"EC2\",\"IAM\",\"S3\",\"VPC\"]");
    }
}
