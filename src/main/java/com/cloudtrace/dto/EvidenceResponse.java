package com.cloudtrace.dto;

import java.time.Instant;

import com.cloudtrace.model.Evidence;
import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * Response describing a preserved evidence item. The absolute filesystem path is never
 * returned; storedAs is relative to the evidence store root. parsing is only present in the
 * upload response; sourceDetail only for evidence acquired through the AWS API (Stage 13).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record EvidenceResponse(
        Long id,
        String evidenceNumber,
        Long caseId,
        String fileName,
        String evidenceType,
        String acquisitionMode,
        Instant acquiredAt,
        String sha256,
        Long sizeBytes,
        String integrityStatus,
        String storedAs,
        String sourceDetail,
        ParseStatistics parsing,
        String note) {

    public static final String SYNTHETIC_NOTE =
            "Hash computed from the stored copy. Evidence content is synthetic CloudTrail-compatible or "
                    + "VPC Flow Log-format data unless stated otherwise, not genuine AWS evidence.";

    public static EvidenceResponse from(Evidence e) {
        return from(e, null);
    }

    public static EvidenceResponse from(Evidence e, ParseStatistics parsing) {
        return new EvidenceResponse(
                e.getId(),
                e.getEvidenceNumber(),
                e.getCaseId(),
                e.getFileName(),
                e.getEvidenceType(),
                e.getAcquisitionMode(),
                e.getAcquiredAt(),
                e.getSha256(),
                e.getSizeBytes(),
                e.getIntegrityStatus().name(),
                e.getRawFilePath(),
                e.getSourceDetail(),
                parsing,
                SYNTHETIC_NOTE);
    }
}
