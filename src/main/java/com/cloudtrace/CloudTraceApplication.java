package com.cloudtrace;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point for the CloudTrace post-incident cloud forensics backend.
 */
@SpringBootApplication
public class CloudTraceApplication {

    public static void main(String[] args) {
        SpringApplication.run(CloudTraceApplication.class, args);
    }
}
