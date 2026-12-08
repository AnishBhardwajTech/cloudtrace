package com.cloudtrace.detection;

import java.util.Optional;

import org.springframework.stereotype.Component;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Severity;

/**
 * CT-R001: an IAM access key was created. New long-term credentials are a common
 * persistence step after an account is compromised, but admins also create keys legitimately,
 * so severity is MEDIUM on its own.
 */
@Component
public class CreateAccessKeyRule implements DetectionRule {

    public static final String RULE_ID = "CT-R001";

    @Override
    public String ruleId() {
        return RULE_ID;
    }

    @Override
    public Optional<RuleMatch> evaluate(CloudEvent event) {
        if (!"CreateAccessKey".equals(event.getAction())) {
            return Optional.empty();
        }
        String targetUser = EventParameters.text(EventParameters.of(event), "userName");
        if (targetUser == null) {
            targetUser = event.getPrincipal();
        }
        String reason = String.format(
                "%s called CreateAccessKey for IAM user '%s' from %s at %s. A new access key gives "
                        + "long-term programmatic access to the account.",
                event.getPrincipal(), targetUser, EventParameters.orUnknown(event.getSourceIp()), event.getTimestamp());
        return Optional.of(new RuleMatch(
                "Access key created",
                "An IAM access key was created. New long-term credentials can be used to keep access to an account.",
                Severity.MEDIUM,
                MitreCatalog.ADDITIONAL_CLOUD_CREDENTIALS.name(),
                MitreCatalog.ADDITIONAL_CLOUD_CREDENTIALS.id(),
                reason));
    }
}
