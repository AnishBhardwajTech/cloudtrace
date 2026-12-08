package com.cloudtrace;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.forwardedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Files;
import java.nio.file.Path;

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

import com.fasterxml.jackson.databind.ObjectMapper;

/** Stage 15: the read endpoints the dashboard needs, and the dashboard files themselves. */
@SpringBootTest
@AutoConfigureMockMvc
class DashboardTests {

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-dashboard-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private long newCase(String name) throws Exception {
        return objectMapper.readTree(mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"" + name + "\",\"investigator\":\"Tester\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("id").asLong();
    }

    @Test
    void listsCasesNewestFirstAndGetsOneCase() throws Exception {
        long first = newCase("First dashboard case");
        long second = newCase("Second dashboard case");

        mockMvc.perform(get("/api/cases"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(second))
                .andExpect(jsonPath("$[1].id").value(first));

        mockMvc.perform(get("/api/cases/" + first))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.caseName").value("First dashboard case"));

        mockMvc.perform(get("/api/cases/999999")).andExpect(status().isNotFound());
    }

    @Test
    void listsEvidenceForCase() throws Exception {
        long caseId = newCase("Evidence list");
        mockMvc.perform(get("/api/cases/" + caseId + "/evidence"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(0));

        byte[] data = Files.readAllBytes(Path.of("dataset", "credential-compromise.json"));
        mockMvc.perform(multipart("/api/cases/" + caseId + "/evidence")
                        .file(new MockMultipartFile("file", "credential-compromise.json", "application/json", data)))
                .andExpect(status().isCreated());

        mockMvc.perform(get("/api/cases/" + caseId + "/evidence"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].fileName").value("credential-compromise.json"));

        mockMvc.perform(get("/api/cases/999999/evidence")).andExpect(status().isNotFound());
    }

    @Test
    void servesDashboardFiles() throws Exception {
        mockMvc.perform(get("/")).andExpect(forwardedUrl("index.html"));
        mockMvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.content()
                        .string(containsString("CloudTrace Dashboard")));
        mockMvc.perform(get("/js/dashboard.js")).andExpect(status().isOk());
        mockMvc.perform(get("/css/dashboard.css")).andExpect(status().isOk());
        mockMvc.perform(get("/img/logo.svg")).andExpect(status().isOk());
    }
}
