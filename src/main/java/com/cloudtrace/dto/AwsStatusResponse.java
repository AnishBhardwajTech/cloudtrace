package com.cloudtrace.dto;

import java.util.List;

/**
 * GET /api/aws/status: whether live acquisition is enabled and how it is configured. Makes no
 * AWS call and never shows credentials.
 */
public record AwsStatusResponse(
        boolean acquisitionEnabled,
        String defaultRegion,
        String credentialsSource,
        String endpoint,
        int maxEventsPerAcquisition,
        List<String> apiCallsUsed,
        String note) {
}
