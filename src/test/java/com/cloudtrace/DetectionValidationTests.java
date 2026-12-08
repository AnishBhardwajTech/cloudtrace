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

/**
 * Stage 14: detection-validation suite.
 *
 * <p>For each attack technique, a small synthetic evidence file in {@code dataset/validation/}
 * (see EXPECTED.md) is uploaded through the real pipeline, analysed, and the resulting findings and
 * incidents are checked against what CloudTrace should detect. This proves end to end that every
 * detection rule and correlation catches its technique, and that a benign control does not raise an
 * incident. Nothing here runs against a real AWS account; all data is synthetic.
 */
@SpringBootTest
@AutoConfigureMockMvc
class DetectionValidationTests {

    private static final Path DIR = Path.of("dataset", "validation");

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-validation-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private long newCase(String name) throws Exception {
        return objectMapper.readTree(mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"" + name + "\",\"investigator\":\"Validation\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("id").asLong();
    }

    private void upload(long caseId, String file) throws Exception {
        byte[] data = Files.readAllBytes(DIR.resolve(file));
        String contentType = file.endsWith(".json") ? "application/json" : "text/plain";
        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", file, contentType, data)))
                .andExpect(status().isCreated());
    }

    private JsonNode analyze(long caseId) throws Exception {
        return objectMapper.readTree(mockMvc.perform(post("/api/cases/{id}/analyze", caseId))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    private List<String> firedRules(long caseId) throws Exception {
        JsonNode findings = objectMapper.readTree(mockMvc.perform(get("/api/cases/{id}/findings", caseId))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        List<String> rules = new ArrayList<>();
        findings.forEach(f -> rules.add(f.get("ruleId").asText()));
        return rules;
    }

    private JsonNode incidents(long caseId) throws Exception {
        return objectMapper.readTree(mockMvc.perform(get("/api/cases/{id}/incidents", caseId))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    /** Runs one single-file scenario and asserts exactly which rule fired and that no incident was raised. */
    private void expectSingleRule(String file, String rule) throws Exception {
        long caseId = newCase(file);
        upload(caseId, file);
        analyze(caseId);
        assertThat(firedRules(caseId)).as("rules fired for %s", file).containsExactly(rule);
        assertThat(incidents(caseId)).as("incidents for %s", file).isEmpty();
    }

    @Test
    void ct_r001_detectsNewAccessKey() throws Exception {
        expectSingleRule("s01-create-access-key.json", "CT-R001");
    }

    @Test
    void ct_r002_detectsAdminPolicyAttachment() throws Exception {
        expectSingleRule("s02-attach-admin-policy.json", "CT-R002");
    }

    @Test
    void ct_r003_detectsSshOpenedToTheWorld() throws Exception {
        expectSingleRule("s03-open-ssh-to-world.json", "CT-R003");
    }

    @Test
    void ct_r004_detectsSensitiveBucketRead() throws Exception {
        expectSingleRule("s04-read-sensitive-s3.json", "CT-R004");
    }

    @Test
    void ct_r005_detectsTrailDeletion() throws Exception {
        expectSingleRule("s05-delete-trail.json", "CT-R005");
    }

    @Test
    void ct_r005_detectsStopLogging() throws Exception {
        expectSingleRule("s05b-stop-logging.json", "CT-R005");
    }

    @Test
    void ct_n001_detectsInboundSshFromInternet() throws Exception {
        expectSingleRule("s06-inbound-ssh.log", "CT-N001");
    }

    @Test
    void ct_n002_detectsLargeOutboundTransfer() throws Exception {
        expectSingleRule("s07-large-outbound.log", "CT-N002");
    }

    @Test
    void ct_c001_correlatesCredentialCompromiseChain() throws Exception {
        long caseId = newCase("credential chain");
        upload(caseId, "s08-credential-compromise-chain.json");
        analyze(caseId);
        assertThat(firedRules(caseId)).contains("CT-R001", "CT-R002", "CT-R005");

        JsonNode incidents = incidents(caseId);
        assertThat(incidents).hasSize(1);
        JsonNode incident = incidents.get(0);
        assertThat(incident.get("classification").asText()).isEqualTo("Possible AWS Account Compromise");
        assertThat(incident.get("severity").asText()).isEqualTo("CRITICAL");
        assertThat(incident.get("confidence").asText()).isEqualTo("HIGH");
        assertThat(incident.get("principal").asText()).isEqualTo("victim-user");
        List<String> linked = new ArrayList<>();
        incident.get("linkedFindings").forEach(l -> linked.add(l.get("ruleId").asText()));
        assertThat(linked).containsExactly("CT-R001", "CT-R002", "CT-R005");
    }

    @Test
    void ct_c002_correlatesNetworkIntrusion() throws Exception {
        long caseId = newCase("network intrusion");
        upload(caseId, "s09-network-intrusion-ctrail.json");
        upload(caseId, "s09-network-intrusion-flow.log");
        analyze(caseId);
        assertThat(firedRules(caseId)).contains("CT-R003", "CT-N001", "CT-N002");

        JsonNode incidents = incidents(caseId);
        assertThat(incidents).hasSize(1);
        List<String> linked = new ArrayList<>();
        incidents.get(0).get("linkedFindings").forEach(l -> linked.add(l.get("ruleId").asText()));
        assertThat(linked).contains("CT-R003", "CT-N001", "CT-N002");
    }

    @Test
    void benignAdminControlRaisesNoIncidentAndNoAdminFinding() throws Exception {
        long caseId = newCase("benign control");
        upload(caseId, "s10-benign-admin-control.json");
        analyze(caseId);
        // The key rotation is a CT-R001 finding, but ReadOnlyAccess must not trigger CT-R002,
        // and a lone key creation must not be escalated to an incident.
        assertThat(firedRules(caseId)).containsExactly("CT-R001");
        assertThat(incidents(caseId)).isEmpty();
    }
}
