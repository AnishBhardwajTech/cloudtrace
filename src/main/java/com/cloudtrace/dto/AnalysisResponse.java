package com.cloudtrace.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Statistics returned by POST /api/cases/{caseId}/analyze.
 */
public record AnalysisResponse(
        Long caseId,
        String status,
        Instant analyzedAt,
        long eventsAnalyzed,
        List<String> rulesApplied,
        int findingsCreated,
        Map<String, Long> severityBreakdown,
        int incidentsCreated,
        String note) {
}
