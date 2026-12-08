package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.cloudtrace.correlation.CorrelatedFinding;
import com.cloudtrace.correlation.CredentialCompromiseRule;
import com.cloudtrace.correlation.IncidentCandidate;
import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Confidence;
import com.cloudtrace.model.Finding;
import com.cloudtrace.model.Severity;

class CredentialCompromiseRuleTests {

    private final CredentialCompromiseRule rule = new CredentialCompromiseRule(30);

    private static CorrelatedFinding finding(String ruleId, String principal, String time) {
        CloudEvent event = new CloudEvent(1L, 1L, Instant.parse("2026-10-10T" + time + ":00Z"), "AWS", "CLOUDTRAIL",
                "IAM", "Action", principal, "203.0.113.50", "us-east-1", "resource", null, 0);
        Finding f = new Finding(1L, 1L, 1L, ruleId, ruleId + " title", "description", Severity.HIGH,
                "TO_VERIFY", null, "reason");
        return new CorrelatedFinding(f, event);
    }

    @Test
    void fullSequenceWithinWindowIsCriticalHigh() {
        List<IncidentCandidate> result = rule.correlate(List.of(
                finding("CT-R005", "victim-user", "10:25"),
                finding("CT-R001", "victim-user", "10:04"),
                finding("CT-R002", "victim-user", "10:06"),
                finding("CT-R004", "victim-user", "10:15")));

        assertThat(result).hasSize(1);
        IncidentCandidate incident = result.get(0);
        assertThat(incident.severity()).isEqualTo(Severity.CRITICAL);
        assertThat(incident.confidence()).isEqualTo(Confidence.HIGH);
        assertThat(incident.principal()).isEqualTo("victim-user");
        assertThat(incident.linkedFindings()).extracting(CorrelatedFinding::ruleId)
                .containsExactly("CT-R001", "CT-R002", "CT-R005");
        assertThat(incident.reason()).contains("within 21 minutes").contains("does not prove malicious intent");
    }

    @Test
    void sequenceSpreadOver31MinutesFallsBackToPartial() {
        List<IncidentCandidate> result = rule.correlate(List.of(
                finding("CT-R001", "victim-user", "10:00"),
                finding("CT-R002", "victim-user", "10:10"),
                finding("CT-R005", "victim-user", "10:31")));

        assertThat(result).hasSize(1);
        assertThat(result.get(0).severity()).isEqualTo(Severity.HIGH);
        assertThat(result.get(0).confidence()).isEqualTo(Confidence.MEDIUM);
        assertThat(result.get(0).linkedFindings()).extracting(CorrelatedFinding::ruleId)
                .containsExactly("CT-R001", "CT-R002");
    }

    @Test
    void wrongOrderDoesNotMatchFullSequence() {
        List<IncidentCandidate> result = rule.correlate(List.of(
                finding("CT-R005", "victim-user", "10:00"),
                finding("CT-R002", "victim-user", "10:05"),
                finding("CT-R001", "victim-user", "10:10")));
        assertThat(result).isEmpty();
    }

    @Test
    void differentPrincipalsAreNotCorrelated() {
        List<IncidentCandidate> result = rule.correlate(List.of(
                finding("CT-R001", "alice", "10:00"),
                finding("CT-R002", "bob", "10:05"),
                finding("CT-R005", "carol", "10:10")));
        assertThat(result).isEmpty();
    }

    @Test
    void singleFindingIsNotAnIncident() {
        assertThat(rule.correlate(List.of(finding("CT-R001", "admin-jane", "14:30")))).isEmpty();
    }

    @Test
    void adminThenTrailIsPartial() {
        List<IncidentCandidate> result = rule.correlate(List.of(
                finding("CT-R002", "victim-user", "10:06"),
                finding("CT-R005", "victim-user", "10:25")));
        assertThat(result).hasSize(1);
        assertThat(result.get(0).severity()).isEqualTo(Severity.HIGH);
        assertThat(result.get(0).linkedFindings()).extracting(CorrelatedFinding::ruleId)
                .containsExactly("CT-R002", "CT-R005");
    }
}
