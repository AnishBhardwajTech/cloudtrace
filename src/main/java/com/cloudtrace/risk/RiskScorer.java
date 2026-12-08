package com.cloudtrace.risk;

import java.util.Collection;
import java.util.List;

import com.cloudtrace.model.Confidence;
import com.cloudtrace.model.Severity;

/**
 * The CloudTrace risk formula (Stage 10). Deterministic and explainable: every number below is
 * written out in FORMULA, which the API returns so an investigator can recompute any score.
 * Scores are computed when read, from stored severities, incident links and confidence.
 */
public final class RiskScorer {

    public static final int CORRELATION_BONUS = 10;
    public static final int HIGH_CONFIDENCE_BONUS = 5;
    public static final int PER_EXTRA_TACTIC_BONUS = 3;
    public static final int MAX_SCORE = 100;

    public static final List<String> FORMULA = List.of(
            "Finding score = severity base (LOW 20, MEDIUM 40, HIGH 65, CRITICAL 85)"
                    + " + 10 if the finding is part of an incident; maximum 100.",
            "Incident score = highest linked finding score + 5 if confidence is HIGH"
                    + " + 3 for each ATT&CK tactic beyond the first that its findings cover; maximum 100.",
            "Case score = highest incident or finding score in the case; 0 if there are no findings.",
            "Level: 0-29 LOW, 30-54 MEDIUM, 55-79 HIGH, 80-100 CRITICAL.",
            "Scores rank what to review first. They are not probabilities and do not prove an attack.");

    private RiskScorer() {
    }

    public static int severityBase(Severity severity) {
        return switch (severity) {
            case LOW -> 20;
            case MEDIUM -> 40;
            case HIGH -> 65;
            case CRITICAL -> 85;
        };
    }

    public static int findingScore(Severity severity, boolean correlated) {
        return Math.min(MAX_SCORE, severityBase(severity) + (correlated ? CORRELATION_BONUS : 0));
    }

    /**
     * @param linkedFindingScores scores of the findings linked to the incident
     * @param tacticCount number of distinct ATT&CK tactics those findings cover
     */
    public static int incidentScore(Collection<Integer> linkedFindingScores, Confidence confidence, int tacticCount) {
        int highest = linkedFindingScores.stream().mapToInt(Integer::intValue).max().orElse(0);
        int score = highest
                + (confidence == Confidence.HIGH ? HIGH_CONFIDENCE_BONUS : 0)
                + PER_EXTRA_TACTIC_BONUS * Math.max(0, tacticCount - 1);
        return Math.min(MAX_SCORE, score);
    }

    public static int caseScore(Collection<Integer> incidentScores, Collection<Integer> findingScores) {
        int highestIncident = incidentScores.stream().mapToInt(Integer::intValue).max().orElse(0);
        int highestFinding = findingScores.stream().mapToInt(Integer::intValue).max().orElse(0);
        return Math.max(highestIncident, highestFinding);
    }
}
