package com.cloudtrace.dto;

import java.time.Instant;
import java.util.List;

/**
 * API view of a finding with its provenance: triggering event, evidence and the evidence's
 * recorded SHA-256. Stage 10 adds the verified ATT&CK tactics and the finding's risk score and level.
 */
public record FindingResponse(
        Long id,
        String findingNumber,
        String ruleId,
        String title,
        String severity,
        String description,
        String reason,
        Instant timestamp,
        String principal,
        String service,
        String action,
        String sourceIp,
        String resource,
        Long eventId,
        Integer rawEventIndex,
        Long evidenceId,
        String evidenceNumber,
        String evidenceSha256,
        Long incidentId,
        String mitreTechniqueId,
        String mitreTechnique,
        String mitreStatus,
        List<String> mitreTactics,
        String mitreUrl,
        int riskScore,
        String riskLevel) {
}
