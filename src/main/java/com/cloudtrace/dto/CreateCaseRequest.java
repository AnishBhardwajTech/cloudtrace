package com.cloudtrace.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Request body for POST /api/cases.
 */
public record CreateCaseRequest(
        @NotBlank(message = "caseName is required")
        @Size(max = 200, message = "caseName must be at most 200 characters")
        String caseName,

        @NotBlank(message = "investigator is required")
        @Size(max = 100, message = "investigator must be at most 100 characters")
        String investigator,

        @Size(max = 30, message = "region must be at most 30 characters")
        String region,

        @Size(max = 100, message = "suspectedUser must be at most 100 characters")
        String suspectedUser) {
}
