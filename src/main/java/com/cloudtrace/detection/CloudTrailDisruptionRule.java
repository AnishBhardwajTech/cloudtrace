package com.cloudtrace.detection;

import java.util.Optional;
import java.util.Set;

import org.springframework.stereotype.Component;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Severity;

/**
 * CT-R005: a CloudTrail trail was deleted or its logging stopped. Activity after this point
 * may no longer be recorded, so it is CRITICAL.
 */
@Component
public class CloudTrailDisruptionRule implements DetectionRule {

    public static final String RULE_ID = "CT-R005";
    private static final Set<String> ACTIONS = Set.of("DeleteTrail", "StopLogging");

    @Override
    public String ruleId() {
        return RULE_ID;
    }

    @Override
    public Optional<RuleMatch> evaluate(CloudEvent event) {
        if (!ACTIONS.contains(event.getAction())) {
            return Optional.empty();
        }
        String trail = EventParameters.text(EventParameters.of(event), "name");
        String reason = String.format(
                "%s called %s on trail '%s' from %s at %s. Logging may be interrupted from this point, so later "
                        + "activity may be missing from the evidence.",
                event.getPrincipal(), event.getAction(), EventParameters.orUnknown(trail),
                EventParameters.orUnknown(event.getSourceIp()), event.getTimestamp());
        return Optional.of(new RuleMatch(
                "CloudTrail logging disrupted",
                "A CloudTrail trail was deleted or its logging was stopped.",
                Severity.CRITICAL,
                MitreCatalog.DISABLE_OR_MODIFY_CLOUD_LOG.name(),
                MitreCatalog.DISABLE_OR_MODIFY_CLOUD_LOG.id(),
                reason));
    }
}
