package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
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
class EventControllerTests {

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-event-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private long createCase() throws Exception {
        String body = mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"Test\",\"investigator\":\"Tester\"}"))
                .andReturn().getResponse().getContentAsString();
        return objectMapper.readTree(body).get("id").asLong();
    }

    private JsonNode getJson(String url, long caseId) throws Exception {
        String body = mockMvc.perform(get(url, caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return objectMapper.readTree(body);
    }

    @Test
    void parsesGeneratedDatasetIntoSortedTimeline() throws Exception {
        long caseId = createCase();
        byte[] dataset = Files.readAllBytes(Path.of("dataset", "credential-compromise.json"));

        String body = mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "credential-compromise.json", "application/json", dataset)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        JsonNode upload = objectMapper.readTree(body);
        assertThat(upload.at("/parsing/recordsReceived").asInt()).isEqualTo(50);
        assertThat(upload.at("/parsing/recordsParsed").asInt()).isEqualTo(50);
        assertThat(upload.at("/parsing/recordsFailed").asInt()).isZero();
        assertThat(upload.get("sizeBytes").asLong()).isEqualTo(dataset.length);

        JsonNode timeline = getJson("/api/cases/{id}/timeline", caseId);
        assertThat(timeline).hasSize(50);
        List<Instant> times = new ArrayList<>();
        timeline.forEach(e -> times.add(Instant.parse(e.get("timestamp").asText())));
        assertThat(times).isSorted();

        JsonNode sshEvent = null;
        JsonNode deleteTrail = null;
        for (JsonNode e : timeline) {
            if ("AuthorizeSecurityGroupIngress".equals(e.get("action").asText())) {
                sshEvent = e;
            }
            if ("DeleteTrail".equals(e.get("action").asText())) {
                deleteTrail = e;
            }
        }
        assertThat(sshEvent.get("service").asText()).isEqualTo("EC2");
        assertThat(sshEvent.get("principal").asText()).isEqualTo("victim-user");
        assertThat(sshEvent.get("sourceIp").asText()).isEqualTo("203.0.113.50");
        assertThat(sshEvent.at("/requestParameters/ipPermissions/items/0/fromPort").asInt()).isEqualTo(22);
        assertThat(deleteTrail.get("service").asText()).isEqualTo("CloudTrail");
        assertThat(deleteTrail.get("timestamp").asText()).isEqualTo("2026-10-10T10:25:00Z");

        JsonNode events = getJson("/api/cases/{id}/events", caseId);
        assertThat(events).hasSize(50);
        assertThat(events.get(0).get("rawEventIndex").asInt()).isZero();
    }

    @Test
    void malformedRecordsAreCountedNotFatal() throws Exception {
        long caseId = createCase();
        String json = "{\"Records\":["
                + "{\"eventTime\":\"2026-10-10T09:00:00Z\",\"eventName\":\"ListUsers\","
                + "\"eventSource\":\"iam.amazonaws.com\",\"userIdentity\":null},"
                + "{\"eventName\":\"NoTime\"},"
                + "\"not an object\""
                + "]}";

        String body = mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "partial.json", "application/json",
                                json.getBytes(StandardCharsets.UTF_8))))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        JsonNode upload = objectMapper.readTree(body);
        assertThat(upload.at("/parsing/recordsReceived").asInt()).isEqualTo(3);
        assertThat(upload.at("/parsing/recordsParsed").asInt()).isEqualTo(1);
        assertThat(upload.at("/parsing/recordsFailed").asInt()).isEqualTo(2);

        JsonNode events = getJson("/api/cases/{id}/events", caseId);
        assertThat(events.get(0).get("principal").asText()).isEqualTo("UNKNOWN");
        assertThat(events.get(0).get("service").asText()).isEqualTo("IAM");
    }

    @Test
    void rejectsFileWithoutRecordsArray() throws Exception {
        long caseId = createCase();
        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "x.json", "application/json",
                                "{\"foo\":1}".getBytes(StandardCharsets.UTF_8))))
                .andExpect(status().isUnprocessableEntity());
        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "y.json", "application/json",
                                "{not json".getBytes(StandardCharsets.UTF_8))))
                .andExpect(status().isUnprocessableEntity());

        assertThat(getJson("/api/cases/{id}/events", caseId)).isEmpty();
        mockMvc.perform(get("/api/cases/{id}/timeline", 99999)).andExpect(status().isNotFound());
    }
}
