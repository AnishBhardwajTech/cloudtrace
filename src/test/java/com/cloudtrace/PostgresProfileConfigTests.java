package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Properties;

import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.PropertiesLoaderUtils;

/**
 * Checks the "postgres" profile file without needing a PostgreSQL server: it must select the
 * PostgreSQL driver, read connection details from environment variables, never contain a
 * password, and switch off the H2 console.
 */
class PostgresProfileConfigTests {

    @Test
    void postgresProfileReadsConnectionFromEnvironment() throws Exception {
        Properties props = PropertiesLoaderUtils.loadProperties(
                new ClassPathResource("application-postgres.properties"));

        assertThat(props.getProperty("spring.datasource.driver-class-name")).isEqualTo("org.postgresql.Driver");
        assertThat(props.getProperty("spring.datasource.url"))
                .isEqualTo("${CLOUDTRACE_DB_URL:jdbc:postgresql://localhost:5432/cloudtrace}");
        assertThat(props.getProperty("spring.datasource.username")).isEqualTo("${CLOUDTRACE_DB_USER:cloudtrace}");
        assertThat(props.getProperty("spring.datasource.password")).isEqualTo("${CLOUDTRACE_DB_PASSWORD}");
        assertThat(props.getProperty("spring.h2.console.enabled")).isEqualTo("false");
    }
}
