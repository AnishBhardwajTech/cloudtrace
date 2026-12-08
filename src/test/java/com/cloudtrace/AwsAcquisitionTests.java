package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Stage 13: the real AWS SDK client, pointed at FakeCloudTrailServer through
 * cloudtrace.aws.endpoint-override. Exercises request signing, the JSON protocol, pagination and
 * error mapping without an AWS account. Not a test against real AWS.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AwsAcquisitionTests {

    @TempDir
    static Path evidenceStore;

    static FakeCloudTrailServer fake;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) throws Exception {
        fake = new FakeCloudTrailServer(Path.of("dataset", "credential-compromise.json"));
        // Dummy credentials for the SDK's default chain; the fake server never validates them.
        System.setProperty("aws.accessKeyId", "AKIDEXAMPLETEST00001");
        System.setProperty("aws.secretAccessKey", "test-secret-not-real");
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-aws-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
        registry.add("cloudtrace.aws.acquisition.enabled", () -> "true");
        registry.add("cloudtrace.aws.endpoint-override", fake::endpoint);
    }

    @AfterAll
    static void stopServer() {
        fake.stop();
        System.clearProperty("aws.accessKeyId");
        System.clearProperty("aws.secretAccessKey");
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private long newCase() throws Exception {
        return objectMapper.readTree(mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"Live\",\"investigator\":\"Tester\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("id").asLong();
    }

    private org.springframework.test.web.servlet.ResultActions acquire(long caseId, String body) throws Exception {
        return mockMvc.perform(post("/api/cases/{id}/acquisitions/cloudtrail", caseId)
                .contentType(MediaType.APPLICATION_JSON).content(body));
    }

    @Test
    void acquiresAllPagesAndAnalysisMatchesTheUpload() throws Exception {
        long caseId = newCase();
        fake.requests.clear();
        JsonNode evidence = objectMapper.readTree(acquire(caseId,
                "{\"region\":\"us-east-1\",\"startTime\":\"2026-10-10T00:00:00Z\",\"endTime\":\"2026-10-11T00:00:00Z\"}")
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString());

        assertThat(evidence.get("acquisitionMode").asText()).isEqualTo("AWS_API");
        assertThat(evidence.get("evidenceType").asText()).isEqualTo("CLOUDTRAIL_JSON");
        assertThat(evidence.get("fileName").asText())
                .isEqualTo("cloudtrail-lookupevents-us-east-1-20261010T000000Z-20261011T000000Z.json");
        assertThat(evidence.get("sha256").asText()).hasSize(64);
        assertThat(evidence.get("sourceDetail").asText())
                .contains("LookupEvents").contains("50 event(s) in 3 page(s)").contains("not real AWS");
        assertThat(evidence.at("/parsing/recordsParsed").asInt()).isEqualTo(50);
        assertThat(evidence.at("/parsing/recordsFailed").asInt()).isZero();

        // Three signed LookupEvents calls; the second and third carry the NextToken.
        assertThat(fake.requests).hasSize(3);
        assertThat(fake.requests.get(1).get("NextToken").asText()).isEqualTo("20");
        assertThat(fake.authorizationHeaders.get(fake.authorizationHeaders.size() - 1))
                .startsWith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLETEST00001/");

        // The stored file verifies, and analysis gives the same result as the uploaded dataset.
        mockMvc.perform(post("/api/evidence/{id}/verify", evidence.get("id").asLong()))
                .andExpect(status().isOk());
        JsonNode analysis = objectMapper.readTree(mockMvc.perform(post("/api/cases/{id}/analyze", caseId))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(analysis.get("findingsCreated").asInt()).isEqualTo(6);
        assertThat(analysis.get("incidentsCreated").asInt()).isEqualTo(1);
    }

    @Test
    void filterAndMaxEventsAreSentToAws() throws Exception {
        long caseId = newCase();
        JsonNode evidence = objectMapper.readTree(acquire(caseId,
                "{\"startTime\":\"2026-10-10T00:00:00Z\",\"endTime\":\"2026-10-11T00:00:00Z\","
                        + "\"lookupAttributeKey\":\"Username\",\"lookupAttributeValue\":\"victim-user\"}")
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString());
        assertThat(evidence.get("sourceDetail").asText()).contains("filter Username=victim-user");
        int victimEvents = evidence.at("/parsing/recordsParsed").asInt();
        assertThat(victimEvents).isEqualTo(18);   // records whose userIdentity.userName is victim-user

        JsonNode limited = objectMapper.readTree(acquire(caseId,
                "{\"startTime\":\"2026-10-10T00:00:00Z\",\"endTime\":\"2026-10-11T00:00:00Z\",\"maxEvents\":25}")
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString());
        assertThat(limited.at("/parsing/recordsParsed").asInt()).isEqualTo(25);
        assertThat(limited.get("sourceDetail").asText()).contains("2 page(s)").contains("stopped at maxEvents 25");
    }

    @Test
    void invalidRequestsAndAwsErrors() throws Exception {
        long caseId = newCase();
        acquire(caseId, "{\"startTime\":\"2026-10-11T00:00:00Z\",\"endTime\":\"2026-10-10T00:00:00Z\"}")
                .andExpect(status().isBadRequest());
        acquire(caseId, "{\"startTime\":\"2026-01-01T00:00:00Z\",\"endTime\":\"2026-10-10T00:00:00Z\"}")
                .andExpect(status().isBadRequest());
        acquire(caseId, "{\"startTime\":\"2026-10-10T00:00:00Z\",\"endTime\":\"2026-10-11T00:00:00Z\","
                + "\"lookupAttributeKey\":\"Password\",\"lookupAttributeValue\":\"x\"}").andExpect(status().isBadRequest());
        acquire(caseId, "{\"region\":\"mars-north-1\",\"startTime\":\"2026-10-10T00:00:00Z\","
                + "\"endTime\":\"2026-10-11T00:00:00Z\"}").andExpect(status().isBadRequest());
        acquire(9999, "{\"startTime\":\"2026-10-10T00:00:00Z\",\"endTime\":\"2026-10-11T00:00:00Z\"}")
                .andExpect(status().isNotFound());

        fake.denyAccess = true;
        try {
            String body = acquire(caseId, "{\"startTime\":\"2026-10-10T00:00:00Z\",\"endTime\":\"2026-10-11T00:00:00Z\"}")
                    .andExpect(status().isBadGateway()).andReturn().getResponse().getContentAsString();
            assertThat(body).contains("AccessDeniedException");
        } finally {
            fake.denyAccess = false;
        }
        // Nothing was stored for the rejected or failed requests.
        JsonNode summary = objectMapper.readTree(mockMvc.perform(get("/api/cases/{id}/summary", caseId))
                .andReturn().getResponse().getContentAsString());
        assertThat(summary.get("evidenceCount").asInt()).isZero();
        assertThat(Files.exists(evidenceStore.resolve("case-" + caseId))).isFalse();
    }

    @Test
    void statusShowsConfigurationWithoutCallingAws() throws Exception {
        int before = fake.requests.size();
        JsonNode status = objectMapper.readTree(mockMvc.perform(get("/api/aws/status")).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        assertThat(status.get("acquisitionEnabled").asBoolean()).isTrue();
        assertThat(status.get("endpoint").asText()).contains("not real AWS");
        assertThat(status.get("apiCallsUsed").toString()).isEqualTo("[\"cloudtrail:LookupEvents\"]");
        assertThat(fake.requests).hasSize(before);
    }
}
