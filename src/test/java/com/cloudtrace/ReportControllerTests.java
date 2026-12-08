package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.lowagie.text.pdf.PdfReader;
import com.lowagie.text.pdf.parser.PdfTextExtractor;

@SpringBootTest
@AutoConfigureMockMvc
class ReportControllerTests {

    @TempDir
    static Path evidenceStore;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-report-test");
        registry.add("cloudtrace.evidence-store", () -> evidenceStore.toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private long newCase() throws Exception {
        return objectMapper.readTree(mockMvc.perform(post("/api/cases").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"caseName\":\"Report\",\"investigator\":\"Tester\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString()).get("id").asLong();
    }

    private static String text(byte[] pdf) throws Exception {
        try (PdfReader reader = new PdfReader(pdf)) {
            PdfTextExtractor extractor = new PdfTextExtractor(reader);
            StringBuilder sb = new StringBuilder();
            for (int page = 1; page <= reader.getNumberOfPages(); page++) {
                sb.append(extractor.getTextFromPage(page)).append('\n');
            }
            return sb.toString();
        }
    }

    @Test
    void reportForTheFullScenario() throws Exception {
        long caseId = newCase();
        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId).file(new MockMultipartFile("file",
                "credential-compromise.json", "application/json",
                Files.readAllBytes(Path.of("dataset", "credential-compromise.json"))))).andExpect(status().isCreated());
        mockMvc.perform(multipart("/api/cases/{id}/evidence", caseId).file(new MockMultipartFile("file",
                "vpc-flow-logs.log", "text/plain",
                Files.readAllBytes(Path.of("dataset", "vpc-flow-logs.log"))))).andExpect(status().isCreated());
        mockMvc.perform(post("/api/cases/{id}/analyze", caseId)).andExpect(status().isOk());

        MockHttpServletResponse response = mockMvc.perform(get("/api/cases/{id}/report.pdf", caseId))
                .andExpect(status().isOk()).andReturn().getResponse();
        byte[] pdf = response.getContentAsByteArray();

        assertThat(response.getContentType()).isEqualTo("application/pdf");
        assertThat(response.getHeader("Content-Disposition")).contains("CloudTrace-CASE-").contains("-report.pdf");
        assertThat(new String(pdf, 0, 5)).isEqualTo("%PDF-");
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(pdf));
        assertThat(response.getHeader("X-Report-SHA256")).isEqualTo(sha);

        String text = text(pdf);
        assertThat(text).contains("CloudTrace Forensic Report")
                .contains("Possible AWS Account Compromise")
                .contains("Exposed SSH Accessed from the Internet")
                .contains("e6662596e2c454a73ba9b54b1347a1722810d7c10161ab4b293847287a08bfc4")
                .contains("T1685.002")
                .contains("Defense Impairment")
                .contains("100 / 100")
                .contains("victim-user")
                .contains("Page 1 of");
    }

    @Test
    void reportForAnEmptyCaseAndUnknownCase() throws Exception {
        long caseId = newCase();
        byte[] pdf = mockMvc.perform(get("/api/cases/{id}/report.pdf", caseId)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsByteArray();
        assertThat(text(pdf)).contains("No evidence acquired.").contains("No findings.").contains("0 / 100");

        mockMvc.perform(get("/api/cases/{id}/report.pdf", 9999)).andExpect(status().isNotFound());
    }
}
