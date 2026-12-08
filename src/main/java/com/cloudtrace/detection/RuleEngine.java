package com.cloudtrace.detection;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

import org.springframework.stereotype.Component;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Finding;

/**
 * Runs every DetectionRule against every normalized event and builds (unsaved) Findings that
 * reference the triggering event and its evidence. Named RuleEngine so it does not collide
 * with any existing DetectionService bean.
 */
@Component
public class RuleEngine {

    private final List<DetectionRule> rules;

    public RuleEngine(List<DetectionRule> rules) {
        this.rules = rules.stream().sorted(Comparator.comparing(DetectionRule::ruleId)).toList();
    }

    public List<Finding> evaluate(List<CloudEvent> events) {
        List<Finding> findings = new ArrayList<>();
        for (CloudEvent event : events) {
            for (DetectionRule rule : rules) {
                Optional<RuleMatch> match = rule.evaluate(event);
                match.ifPresent(m -> findings.add(new Finding(
                        event.getCaseId(), event.getId(), event.getEvidenceId(), rule.ruleId(),
                        m.title(), m.description(), m.severity(), m.mitreTechnique(), m.mitreTechniqueId(),
                        m.reason())));
            }
        }
        return findings;
    }

    public List<String> ruleIds() {
        return rules.stream().map(DetectionRule::ruleId).toList();
    }
}
