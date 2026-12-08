package com.cloudtrace.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Case-level statistics for GET /api/cases/{caseId}/summary.
 * suspiciousEventCount = number of distinct events referenced by at least one finding.
 * Stage 10 adds the case risk score and level, risk level counts and the ATT&CK tactics observed.
 */
public record SummaryResponse(
        Long caseId,
        String caseNumber,
        String caseName,
        String investigator,
        String status,
        Instant generatedAt,
        int evidenceCount,
        Map<String, Long> integrityStatusCounts,
        long eventCount,
        long suspiciousEventCount,
        int findingCount,
        Map<String, Long> findingSeverityBreakdown,
        String suspectedPrincipal,
        String suspectedPrincipalBasis,
        String reportedSuspectedUser,
        List<String> affectedServices,
        int incidentCount,
        List<IncidentResponse> incidents,
        int caseRiskScore,
        String caseRiskLevel,
        String caseRiskBasis,
        Map<String, Long> findingRiskLevelCounts,
        List<String> tacticsObserved,
        List<String> notes) {
}
