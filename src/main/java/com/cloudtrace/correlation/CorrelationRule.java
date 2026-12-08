package com.cloudtrace.correlation;

import java.util.List;

/**
 * A multi-event correlation rule. It looks across a case's findings (never raw logs) and
 * proposes incidents made of several related findings. Every @Component implementing this
 * interface is run by CorrelationService.
 */
public interface CorrelationRule {

    String ruleId();

    List<IncidentCandidate> correlate(List<CorrelatedFinding> findings);
}
