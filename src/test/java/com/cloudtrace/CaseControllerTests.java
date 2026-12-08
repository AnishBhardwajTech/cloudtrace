package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.TestPropertySource;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestPropertySource(properties = "spring.datasource.url=jdbc:h2:mem:cloudtrace-case-test")
class CaseControllerTests {

    @Autowired
    private TestRestTemplate restTemplate;

    @Test
    @SuppressWarnings("rawtypes")
    void createsCaseWithDisplayNumber() {
        Map<String, String> body = Map.of(
                "caseName", "Suspected credential compromise",
                "investigator", "A. Investigator",
                "region", "us-east-1",
                "suspectedUser", "victim-user");

        ResponseEntity<Map> response = restTemplate.postForEntity("/api/cases", body, Map.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        Number id = (Number) response.getBody().get("id");
        assertThat(response.getBody().get("caseNumber")).isEqualTo(String.format("CASE-%03d", id.longValue()));
        assertThat(response.getBody().get("status")).isEqualTo("OPEN");
        assertThat((String) response.getBody().get("createdAt")).endsWith("Z");
    }

    @Test
    @SuppressWarnings("rawtypes")
    void rejectsMissingRequiredFields() {
        ResponseEntity<Map> response = restTemplate.postForEntity("/api/cases", Map.of("region", "us-east-1"),
                Map.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        Map fieldErrors = (Map) response.getBody().get("fieldErrors");
        assertThat(fieldErrors).containsKeys("caseName", "investigator");
        assertThat(response.getBody()).doesNotContainKey("trace");
    }
}
