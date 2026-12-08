package com.cloudtrace.correlation;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.cloudtrace.detection.AdminPolicyAttachmentRule;
import com.cloudtrace.detection.CloudTrailDisruptionRule;
import com.cloudtrace.detection.CreateAccessKeyRule;
import com.cloudtrace.model.Confidence;
import com.cloudtrace.model.Severity;

/**
 * CT-C001 "Possible AWS Account Compromise". For each principal, looks for this ordered
 * sequence of findings inside one time window (default 30 minutes, first to last stage):
 *
 *   CT-R001 CreateAccessKey  ->  CT-R002 AdministratorAccess attached  ->  CT-R005 DeleteTrail/StopLogging
 *
 * Full sequence: severity CRITICAL, confidence HIGH.
 * Partial match (prototype heuristic, exactly these two pairs, ordered, inside the window):
 *   CT-R001 -> CT-R002   or   CT-R002 -> CT-R005   : severity HIGH, confidence MEDIUM.
 * Anything else (a single finding, other combinations, different principals, outside the window)
 * produces no incident. At most one incident per principal; the full sequence wins over a partial one.
 */
@Component
public class CredentialCompromiseRule implements CorrelationRule {

    public static final String RULE_ID = "CT-C001";
    public static final String CLASSIFICATION = "Possible AWS Account Compromise";

    private static final String R001 = CreateAccessKeyRule.RULE_ID;
    private static final String R002 = AdminPolicyAttachmentRule.RULE_ID;
    private static final String R005 = CloudTrailDisruptionRule.RULE_ID;

    private final Duration window;

    public CredentialCompromiseRule(@Value("${cloudtrace.correlation.window-minutes:30}") long windowMinutes) {
        this.window = Duration.ofMinutes(windowMinutes);
    }

    @Override
    public String ruleId() {
        return RULE_ID;
    }

    @Override
    public List<IncidentCandidate> correlate(List<CorrelatedFinding> findings) {
        Map<String, List<CorrelatedFinding>> byPrincipal = new LinkedHashMap<>();
        findings.stream()
                .sorted(Comparator.comparing(CorrelatedFinding::timestamp))
                .forEach(f -> byPrincipal.computeIfAbsent(f.principal(), k -> new ArrayList<>()).add(f));

        List<IncidentCandidate> incidents = new ArrayList<>();
        for (Map.Entry<String, List<CorrelatedFinding>> entry : byPrincipal.entrySet()) {
            match(entry.getKey(), entry.getValue()).ifPresent(incidents::add);
        }
        return incidents;
    }

    private Optional<IncidentCandidate> match(String principal, List<CorrelatedFinding> ordered) {
        List<CorrelatedFinding> keys = only(ordered, R001);
        List<CorrelatedFinding> admins = only(ordered, R002);
        List<CorrelatedFinding> trails = only(ordered, R005);

        // Full sequence: R001 -> R002 -> R005, all within the window measured from the first stage.
        for (CorrelatedFinding key : keys) {
            for (CorrelatedFinding admin : admins) {
                if (!inOrderWithinWindow(key, admin, key)) {
                    continue;
                }
                for (CorrelatedFinding trail : trails) {
                    if (inOrderWithinWindow(admin, trail, key)) {
                        return Optional.of(full(principal, ordered, key, admin, trail));
                    }
                }
            }
        }
        // Partial sequences (prototype heuristic): R001 -> R002, then R002 -> R005.
        for (CorrelatedFinding key : keys) {
            for (CorrelatedFinding admin : admins) {
                if (inOrderWithinWindow(key, admin, key)) {
                    return Optional.of(partial(principal, key, admin,
                            "created an access key and then attached AdministratorAccess"));
                }
            }
        }
        for (CorrelatedFinding admin : admins) {
            for (CorrelatedFinding trail : trails) {
                if (inOrderWithinWindow(admin, trail, admin)) {
                    return Optional.of(partial(principal, admin, trail,
                            "attached AdministratorAccess and then disrupted CloudTrail logging"));
                }
            }
        }
        return Optional.empty();
    }

    /** later is not before earlier, and later is within the window of the sequence start. */
    private boolean inOrderWithinWindow(CorrelatedFinding earlier, CorrelatedFinding later, CorrelatedFinding start) {
        return !later.timestamp().isBefore(earlier.timestamp())
                && Duration.between(start.timestamp(), later.timestamp()).compareTo(window) <= 0;
    }

    private IncidentCandidate full(String principal, List<CorrelatedFinding> all, CorrelatedFinding key,
                                   CorrelatedFinding admin, CorrelatedFinding trail) {
        long minutes = Duration.between(key.timestamp(), trail.timestamp()).toMinutes();
        StringBuilder reason = new StringBuilder(String.format(
                "%s created an access key at %s (%s), attached AdministratorAccess at %s (%s) and disrupted "
                        + "CloudTrail logging at %s (%s), in that order, within %d minutes (window %d minutes). "
                        + "This matches a credential-compromise pattern: new credentials, privilege escalation, "
                        + "then defense evasion.",
                principal, key.timestamp(), key.label(), admin.timestamp(), admin.label(),
                trail.timestamp(), trail.label(), minutes, window.toMinutes()));
        List<String> context = new ArrayList<>();
        for (CorrelatedFinding f : all) {
            boolean stage = f == key || f == admin || f == trail;
            boolean inside = !f.timestamp().isBefore(key.timestamp()) && !f.timestamp().isAfter(trail.timestamp());
            if (!stage && inside) {
                context.add(String.format("%s %s at %s", f.label(), f.finding().getTitle(), f.timestamp()));
            }
        }
        if (!context.isEmpty()) {
            reason.append(" Related findings for the same principal in this period (not required stages, not linked): ")
                    .append(String.join("; ", context)).append('.');
        }
        reason.append(" Probable incident requiring investigator review; it does not prove malicious intent.");
        return new IncidentCandidate(CLASSIFICATION, Severity.CRITICAL, Confidence.HIGH, principal,
                reason.toString(), List.of(key, admin, trail));
    }

    private IncidentCandidate partial(String principal, CorrelatedFinding first, CorrelatedFinding second,
                                      String what) {
        long minutes = Duration.between(first.timestamp(), second.timestamp()).toMinutes();
        String reason = String.format(
                "%s %s (%s at %s, %s at %s) within %d minutes (window %d minutes). Only two of the three stages "
                        + "were found, so confidence is MEDIUM (prototype heuristic). Probable incident requiring "
                        + "investigator review; it does not prove malicious intent.",
                principal, what, first.label(), first.timestamp(), second.label(), second.timestamp(), minutes,
                window.toMinutes());
        return new IncidentCandidate(CLASSIFICATION, Severity.HIGH, Confidence.MEDIUM, principal, reason,
                List.of(first, second));
    }

    private static List<CorrelatedFinding> only(List<CorrelatedFinding> findings, String ruleId) {
        return findings.stream().filter(f -> ruleId.equals(f.ruleId())).toList();
    }
}
