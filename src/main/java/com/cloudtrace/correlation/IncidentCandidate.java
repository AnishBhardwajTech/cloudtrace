package com.cloudtrace.correlation;

import java.util.List;

import com.cloudtrace.model.Confidence;
import com.cloudtrace.model.Severity;

/**
 * What a correlation rule returns: the proposed incident and the findings that formed it.
 */
public record IncidentCandidate(
        String classification,
        Severity severity,
        Confidence confidence,
        String principal,
        String reason,
        List<CorrelatedFinding> linkedFindings) {
}
