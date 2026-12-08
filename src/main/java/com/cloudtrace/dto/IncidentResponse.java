package com.cloudtrace.dto;

import java.time.Instant;
import java.util.List;

import com.cloudtrace.detection.MitreTechnique;

/**
 * API view of an incident with its linked findings and their provenance. Stage 10 adds the
 * incident's risk score and level and the ATT&CK tactics and techniques its findings cover.
 */
public record IncidentResponse(
        Long id,
        String incidentNumber,
        Long caseId,
        String classification,
        String severity,
        String confidence,
        String confidenceNote,
        String principal,
        String reason,
        Instant firstEventAt,
        Instant lastEventAt,
        Instant createdAt,
        String status,
        List<LinkedFinding> linkedFindings,
        int riskScore,
        String riskLevel,
        List<String> tactics,
        List<MitreTechnique> mitreTechniques) {

    public static final String CONFIDENCE_NOTE = "Rule-based heuristic label, not a calibrated probability.";
    public static final String STATUS = "PROBABLE: requires investigator review";

    /** Short form of a finding linked to an incident: Incident -> Finding -> Event -> Evidence -> SHA-256. */
    public record LinkedFinding(
            Long findingId,
            String findingNumber,
            String ruleId,
            String title,
            String severity,
            Instant timestamp,
            Long eventId,
            Integer rawEventIndex,
            Long evidenceId,
            String evidenceNumber,
            String evidenceSha256,
            String mitreTechniqueId,
            int riskScore) {
    }
}
