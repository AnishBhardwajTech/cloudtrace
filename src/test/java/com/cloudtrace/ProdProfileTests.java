package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Path;
import java.util.Properties;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.PropertiesLoaderUtils;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Stage 16: the "prod" profile starts, binds to this PC only unless told otherwise, keeps the H2
 * console off and holds no secrets. (The log file is checked on the running jar; see STAGE-16.md.)
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("prod")
class ProdProfileTests {

    @TempDir
    static Path workDir;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:cloudtrace-prod-test");
        registry.add("CLOUDTRACE_EVIDENCE_STORE", () -> workDir.resolve("evidence").toString());
        registry.add("logging.file.name", () -> workDir.resolve("logs").resolve("cloudtrace.log").toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Value("${server.address}")
    private String serverAddress;

    @Value("${cloudtrace.evidence-store}")
    private String evidenceStore;

    @Test
    void prodProfileStartsLocallyWithoutConsole() throws Exception {
        assertThat(serverAddress).isEqualTo("127.0.0.1");
        assertThat(evidenceStore).isEqualTo(workDir.resolve("evidence").toString());

        mockMvc.perform(get("/api/health")).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("UP"));
        mockMvc.perform(get("/index.html")).andExpect(status().isOk());
        mockMvc.perform(get("/h2-console")).andExpect(status().isNotFound());
    }

    @Test
    void prodProfileHoldsNoSecrets() throws Exception {
        Properties props = PropertiesLoaderUtils.loadProperties(new ClassPathResource("application-prod.properties"));

        assertThat(props.getProperty("server.address")).isEqualTo("${CLOUDTRACE_BIND_ADDRESS:127.0.0.1}");
        assertThat(props.getProperty("spring.h2.console.enabled")).isEqualTo("false");
        assertThat(props.stringPropertyNames()).noneMatch(name -> name.contains("password"));
    }
}
