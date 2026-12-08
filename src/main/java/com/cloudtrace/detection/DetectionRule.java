package com.cloudtrace.detection;

import java.util.Optional;

import com.cloudtrace.model.CloudEvent;

/**
 * One explainable, event-level detection rule. Implementations look only at a normalized
 * CloudEvent (never raw CloudTrail JSON) and return a match with a plain-language reason.
 * Every @Component implementing this interface is picked up by RuleEngine automatically.
 */
public interface DetectionRule {

    /** Stable rule identifier such as CT-R001. */
    String ruleId();

    Optional<RuleMatch> evaluate(CloudEvent event);
}
