package com.cloudtrace.correlation;

import java.time.Instant;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Finding;

/**
 * A finding together with its triggering event, so correlation rules can use the event's
 * principal and timestamp without touching the database.
 */
public record CorrelatedFinding(Finding finding, CloudEvent event) {

    public String ruleId() {
        return finding.getRuleId();
    }

    public String principal() {
        return event.getPrincipal();
    }

    public Instant timestamp() {
        return event.getTimestamp();
    }

    public String label() {
        return finding.getFindingNumber() != null ? finding.getFindingNumber() : finding.getRuleId();
    }
}
