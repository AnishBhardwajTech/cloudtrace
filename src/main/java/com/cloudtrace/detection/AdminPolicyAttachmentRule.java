package com.cloudtrace.detection;

import java.util.Optional;

import org.springframework.stereotype.Component;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Severity;

/**
 * CT-R002: the AWS managed AdministratorAccess policy was attached to an IAM user.
 * Other policies (for example ReadOnlyAccess) do not match.
 */
@Component
public class AdminPolicyAttachmentRule implements DetectionRule {

    public static final String RULE_ID = "CT-R002";

    @Override
    public String ruleId() {
        return RULE_ID;
    }

    @Override
    public Optional<RuleMatch> evaluate(CloudEvent event) {
        if (!"AttachUserPolicy".equals(event.getAction())) {
            return Optional.empty();
        }
        var params = EventParameters.of(event);
        String policyArn = EventParameters.text(params, "policyArn");
        if (policyArn == null || !policyArn.endsWith("/AdministratorAccess")) {
            return Optional.empty();
        }
        String reason = String.format(
                "%s attached %s to IAM user '%s' from %s at %s. This grants full administrative permissions.",
                event.getPrincipal(), policyArn, EventParameters.orUnknown(EventParameters.text(params, "userName")),
                EventParameters.orUnknown(event.getSourceIp()), event.getTimestamp());
        return Optional.of(new RuleMatch(
                "Administrator policy attached",
                "An administrative managed policy (AdministratorAccess) was attached to an IAM user.",
                Severity.HIGH,
                MitreCatalog.ADDITIONAL_CLOUD_ROLES.name(),
                MitreCatalog.ADDITIONAL_CLOUD_ROLES.id(),
                reason));
    }
}
