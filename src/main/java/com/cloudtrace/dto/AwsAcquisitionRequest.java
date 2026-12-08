package com.cloudtrace.dto;

import java.time.Instant;

/**
 * Body of POST /api/cases/{caseId}/acquisitions/cloudtrail (Stage 13). region and maxEvents are
 * optional (defaults from configuration). lookupAttributeKey/Value optionally filter the events,
 * for example Username = victim-user.
 */
public record AwsAcquisitionRequest(
        String region,
        Instant startTime,
        Instant endTime,
        Integer maxEvents,
        String lookupAttributeKey,
        String lookupAttributeValue) {
}
