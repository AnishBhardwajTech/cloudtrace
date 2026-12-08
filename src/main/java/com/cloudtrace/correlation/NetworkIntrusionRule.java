package com.cloudtrace.correlation;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.cloudtrace.detection.EventParameters;
import com.cloudtrace.detection.InboundSshFromInternetRule;
import com.cloudtrace.detection.LargeOutboundTransferRule;
import com.cloudtrace.detection.PublicSshExposureRule;
import com.cloudtrace.model.Confidence;
import com.cloudtrace.model.Severity;

/**
 * CT-C002 "Exposed SSH Accessed from the Internet" (Stage 11). Joins CloudTrail and VPC Flow
 * Log findings:
 *
 *   CT-R003 SSH opened to 0.0.0.0/0  ->  CT-N001 inbound SSH from the internet ACCEPTed
 *                                     (-> CT-N002 large outbound transfer from the accessed host)
 *
 * All within cloudtrace.correlation.network-window-minutes (default 60) of the CT-R003 change.
 * With CT-N002: CRITICAL, otherwise HIGH. Confidence HIGH when the SSH connection came from the
 * same IP address as the API call that opened the security group, otherwise MEDIUM.
 * Limitation: the default flow log format does not name the security group, so the link between
 * the rule change and the connection is by time and port, not by resource.
 */
@Component
public class NetworkIntrusionRule implements CorrelationRule {

    public static final String RULE_ID = "CT-C002";
    public static final String CLASSIFICATION = "Exposed SSH Accessed from the Internet";

    private final Duration window;

    public NetworkIntrusionRule(@Value("${cloudtrace.correlation.network-window-minutes:60}") long windowMinutes) {
        this.window = Duration.ofMinutes(windowMinutes);
    }

    @Override
    public String ruleId() {
        return RULE_ID;
    }

    @Override
    public List<IncidentCandidate> correlate(List<CorrelatedFinding> findings) {
        List<CorrelatedFinding> ordered = findings.stream()
                .sorted(Comparator.comparing(CorrelatedFinding::timestamp)).toList();
        Set<CorrelatedFinding> used = new HashSet<>();
        List<IncidentCandidate> incidents = new ArrayList<>();

        for (CorrelatedFinding exposure : only(ordered, PublicSshExposureRule.RULE_ID)) {
            Instant from = exposure.timestamp();
            Instant until = from.plus(window);

            List<CorrelatedFinding> logins = only(ordered, InboundSshFromInternetRule.RULE_ID).stream()
                    .filter(f -> !used.contains(f) && within(f.timestamp(), from, until)).toList();
            if (logins.isEmpty()) {
                continue;
            }
            Set<String> accessedHosts = new HashSet<>();
            logins.forEach(f -> accessedHosts.add(param(f, "dstaddr")));
            Instant firstLogin = logins.get(0).timestamp();

            List<CorrelatedFinding> transfers = only(ordered, LargeOutboundTransferRule.RULE_ID).stream()
                    .filter(f -> !used.contains(f) && within(f.timestamp(), firstLogin, until)
                            && accessedHosts.contains(param(f, "srcaddr")))
                    .toList();

            String actorIp = exposure.event().getSourceIp();
            boolean sameIp = actorIp != null && logins.stream().anyMatch(f -> actorIp.equals(param(f, "srcaddr")));

            List<CorrelatedFinding> linked = new ArrayList<>();
            linked.add(exposure);
            linked.addAll(logins);
            linked.addAll(transfers);
            used.addAll(linked);

            String sources = String.join(", ", logins.stream().map(f -> param(f, "srcaddr")).distinct().toList());
            StringBuilder reason = new StringBuilder(String.format(
                    "%s opened SSH (tcp/22) to 0.0.0.0/0 at %s (%s). %d minute(s) later an inbound SSH connection "
                            + "from %s to %s was accepted (%s).",
                    exposure.principal(), from, exposure.label(),
                    Duration.between(from, firstLogin).toMinutes(), sources, String.join(", ", accessedHosts),
                    String.join(", ", logins.stream().map(CorrelatedFinding::label).toList())));
            if (!transfers.isEmpty()) {
                reason.append(String.format(" The accessed host then sent a large transfer to the internet (%s).",
                        String.join(", ", transfers.stream().map(CorrelatedFinding::label).toList())));
            }
            reason.append(sameIp
                    ? " The connection came from " + actorIp + ", the same address as the API call that opened the rule."
                    : " The connection source differs from the address of the API call, so attribution is weaker.");
            reason.append(" The flow log does not name the security group; the link is by time and port.");

            incidents.add(new IncidentCandidate(CLASSIFICATION,
                    transfers.isEmpty() ? Severity.HIGH : Severity.CRITICAL,
                    sameIp ? Confidence.HIGH : Confidence.MEDIUM,
                    exposure.principal(), reason.toString(), linked));
        }
        return incidents;
    }

    private static boolean within(Instant t, Instant from, Instant until) {
        return !t.isBefore(from) && !t.isAfter(until);
    }

    private static List<CorrelatedFinding> only(List<CorrelatedFinding> findings, String ruleId) {
        return findings.stream().filter(f -> ruleId.equals(f.ruleId())).toList();
    }

    private static String param(CorrelatedFinding f, String field) {
        return Objects.requireNonNullElse(EventParameters.text(EventParameters.of(f.event()), field), "");
    }
}
