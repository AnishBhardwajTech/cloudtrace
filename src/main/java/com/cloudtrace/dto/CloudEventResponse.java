package com.cloudtrace.dto;

import java.time.Instant;

import com.cloudtrace.model.CloudEvent;
import com.fasterxml.jackson.annotation.JsonRawValue;

/**
 * API view of a normalized event. requestParameters is emitted as embedded JSON (not an
 * escaped string) so it is readable in Postman.
 */
public record CloudEventResponse(
        Long id,
        Long caseId,
        Long evidenceId,
        Integer rawEventIndex,
        Instant timestamp,
        String provider,
        String sourceType,
        String service,
        String action,
        String principal,
        String sourceIp,
        String region,
        String resource,
        @JsonRawValue String requestParameters) {

    public static CloudEventResponse from(CloudEvent e) {
        return new CloudEventResponse(
                e.getId(),
                e.getCaseId(),
                e.getEvidenceId(),
                e.getRawEventIndex(),
                e.getTimestamp(),
                e.getProvider(),
                e.getSourceType(),
                e.getService(),
                e.getAction(),
                e.getPrincipal(),
                e.getSourceIp(),
                e.getRegion(),
                e.getResource(),
                e.getRequestParameters());
    }
}
