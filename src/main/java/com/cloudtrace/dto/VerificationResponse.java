package com.cloudtrace.dto;

import java.time.Instant;

/**
 * Result of re-hashing a preserved evidence file. computedSha256 is null when the file
 * was missing or unreadable.
 */
public record VerificationResponse(
        Long evidenceId,
        String evidenceNumber,
        String integrityStatus,
        String recordedSha256,
        String computedSha256,
        Instant verifiedAt,
        String message) {
}
