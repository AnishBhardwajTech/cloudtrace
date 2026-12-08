package com.cloudtrace.dto;

import java.time.Instant;

import com.cloudtrace.model.InvestigationCase;

/**
 * Response body describing an investigation case.
 */
public record CaseResponse(
        Long id,
        String caseNumber,
        String caseName,
        String investigator,
        String region,
        String suspectedUser,
        String status,
        Instant createdAt) {

    public static CaseResponse from(InvestigationCase c) {
        return new CaseResponse(
                c.getId(),
                c.getCaseNumber(),
                c.getCaseName(),
                c.getInvestigator(),
                c.getRegion(),
                c.getSuspectedUser(),
                c.getStatus().name(),
                c.getCreatedAt());
    }
}
