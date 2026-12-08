package com.cloudtrace.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * GET /api/cases/{caseId}/risk: the case risk score with everything needed to recompute it,
 * plus ATT&CK tactic coverage. Scores rank what to review first; they are not probabilities.
 */
public record RiskResponse(
        Long caseId,
        String caseNumber,
        Instant generatedAt,
        int riskScore,
        String riskLevel,
        String basis,
        Map<String, Long> findingRiskLevelCounts,
        List<IncidentRisk> incidents,
        List<FindingRisk> findings,
        List<TacticCoverage> tacticCoverage,
        String attackVersion,
        String mitreCheckedOn,
        List<String> formula) {

    public record IncidentRisk(
            String incidentNumber,
            String classification,
            String principal,
            String confidence,
            List<String> tactics,
            int riskScore,
            String riskLevel) {
    }

    public record FindingRisk(
            String findingNumber,
            String ruleId,
            String title,
            String severity,
            boolean partOfIncident,
            String principal,
            Instant timestamp,
            String mitreTechniqueId,
            int riskScore,
            String riskLevel) {
    }

    /** One ATT&CK tactic seen in the case, the techniques behind it and the findings that showed it. */
    public record TacticCoverage(
            String tactic,
            List<String> techniques,
            List<String> findingNumbers) {
    }
}
