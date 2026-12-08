package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.cloudtrace.model.Confidence;
import com.cloudtrace.model.Severity;
import com.cloudtrace.risk.RiskLevel;
import com.cloudtrace.risk.RiskScorer;

class RiskScorerTests {

    @Test
    void levelBoundaries() {
        assertThat(RiskLevel.fromScore(0)).isEqualTo(RiskLevel.LOW);
        assertThat(RiskLevel.fromScore(29)).isEqualTo(RiskLevel.LOW);
        assertThat(RiskLevel.fromScore(30)).isEqualTo(RiskLevel.MEDIUM);
        assertThat(RiskLevel.fromScore(54)).isEqualTo(RiskLevel.MEDIUM);
        assertThat(RiskLevel.fromScore(55)).isEqualTo(RiskLevel.HIGH);
        assertThat(RiskLevel.fromScore(79)).isEqualTo(RiskLevel.HIGH);
        assertThat(RiskLevel.fromScore(80)).isEqualTo(RiskLevel.CRITICAL);
        assertThat(RiskLevel.fromScore(100)).isEqualTo(RiskLevel.CRITICAL);
    }

    @Test
    void findingScoreIsSeverityBasePlusCorrelationBonus() {
        assertThat(RiskScorer.findingScore(Severity.LOW, false)).isEqualTo(20);
        assertThat(RiskScorer.findingScore(Severity.MEDIUM, false)).isEqualTo(40);
        assertThat(RiskScorer.findingScore(Severity.MEDIUM, true)).isEqualTo(50);
        assertThat(RiskScorer.findingScore(Severity.HIGH, false)).isEqualTo(65);
        assertThat(RiskScorer.findingScore(Severity.CRITICAL, true)).isEqualTo(95);
    }

    @Test
    void incidentScoreAddsConfidenceAndTacticBonusesUpToTheCap() {
        // 75 + 0 (MEDIUM confidence) + 3 x (2 - 1) tactics = 78
        assertThat(RiskScorer.incidentScore(List.of(50, 75), Confidence.MEDIUM, 2)).isEqualTo(78);
        // 75 + 5 (HIGH confidence) + 0 = 80
        assertThat(RiskScorer.incidentScore(List.of(75), Confidence.HIGH, 1)).isEqualTo(80);
        // 95 + 5 + 3 x 2 = 106, capped at 100
        assertThat(RiskScorer.incidentScore(List.of(50, 75, 95), Confidence.HIGH, 3)).isEqualTo(100);
    }

    @Test
    void caseScoreIsTheHighestIncidentOrFinding() {
        assertThat(RiskScorer.caseScore(List.of(), List.of())).isZero();
        assertThat(RiskScorer.caseScore(List.of(), List.of(40, 65))).isEqualTo(65);
        assertThat(RiskScorer.caseScore(List.of(100), List.of(40, 95))).isEqualTo(100);
    }
}
