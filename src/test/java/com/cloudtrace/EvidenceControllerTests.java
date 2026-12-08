package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;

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
class EvidenceControllerTests {

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-evidence-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    private static final byte[] SAMPLE =
            "{\"Records\":[{\"eventName\":\"ListBuckets\"}]}".getBytes(StandardCharsets.UTF_8);

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private long createCase() throws Exception {
        String body = mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"Test\",\"investigator\":\"Tester\"}"))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return objectMapper.readTree(body).get("id").asLong();
    }

    private JsonNode upload(long caseId, String fileName, byte[] content) throws Exception {
        String body = mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", fileName, "application/json", content)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return objectMapper.readTree(body);
    }

    @Test
    void uploadPreservesFileAndHashesStoredCopy() throws Exception {
        long caseId = createCase();
        JsonNode evidence = upload(caseId, "credential-compromise.json", SAMPLE);

        String expected = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(SAMPLE));
        assertThat(evidence.get("sha256").asText()).isEqualTo(expected);
        assertThat(evidence.get("integrityStatus").asText()).isEqualTo("PRESERVED");
        assertThat(evidence.get("acquisitionMode").asText()).isEqualTo("FILE_IMPORT");
        assertThat(evidence.get("evidenceNumber").asText())
                .isEqualTo(String.format("EVD-%03d", evidence.get("id").asLong()));

        Path stored = evidenceStore.resolve(evidence.get("storedAs").asText());
        assertThat(Files.readAllBytes(stored)).isEqualTo(SAMPLE);
    }

    @Test
    void verifyDetectsVerifiedTamperedAndMissing() throws Exception {
        long caseId = createCase();
        JsonNode evidence = upload(caseId, "credential-compromise.json", SAMPLE);
        long evidenceId = evidence.get("id").asLong();
        Path stored = evidenceStore.resolve(evidence.get("storedAs").asText());

        mockMvc.perform(post("/api/evidence/{id}/verify", evidenceId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integrityStatus").value("VERIFIED"));

        Files.writeString(stored, "{\"Records\":[]}");
        mockMvc.perform(post("/api/evidence/{id}/verify", evidenceId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integrityStatus").value("TAMPERED"));

        Files.delete(stored);
        mockMvc.perform(post("/api/evidence/{id}/verify", evidenceId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integrityStatus").value("MISSING"))
                .andExpect(jsonPath("$.computedSha256").doesNotExist());
    }

    @Test
    void filenameCannotChooseTheDestination() throws Exception {
        long caseId = createCase();
        JsonNode evidence = upload(caseId, "..\\..\\evil.json", SAMPLE);

        assertThat(evidence.get("fileName").asText()).isEqualTo("evil.json");
        assertThat(evidence.get("storedAs").asText()).startsWith("case-" + caseId + "/").doesNotContain("evil");
    }

    @Test
    void rejectsBadRequests() throws Exception {
        long caseId = createCase();

        mockMvc.perform(multipart("/api/cases/{id}/evidence", 99999)
                        .file(new MockMultipartFile("file", "a.json", "application/json", SAMPLE)))
                .andExpect(status().isNotFound());

        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "a.json", "application/json", new byte[0])))
                .andExpect(status().isBadRequest());

        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId)
                        .file(new MockMultipartFile("file", "notes.pdf", "application/pdf", SAMPLE)))
                .andExpect(status().isUnsupportedMediaType());   // .txt is accepted as a flow log since Stage 11

        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId))
                .andExpect(status().isBadRequest());

        mockMvc.perform(post("/api/evidence/{id}/verify", 99999))
                .andExpect(status().isNotFound());
    }
}
