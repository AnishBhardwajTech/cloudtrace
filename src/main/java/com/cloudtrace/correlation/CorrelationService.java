package com.cloudtrace.correlation;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Service;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Finding;
import com.cloudtrace.model.Incident;
import com.cloudtrace.repository.IncidentRepository;

/**
 * Runs every CorrelationRule over a case's stored findings, saves the resulting incidents and
 * links the contributing findings to them through Finding.incidentId. Separate from detection:
 * it never looks at events directly, only at findings and the events they reference.
 * Called by AnalysisService inside its transaction.
 */
@Service
public class CorrelationService {

    private final List<CorrelationRule> rules;
    private final IncidentRepository incidentRepository;

    public CorrelationService(List<CorrelationRule> rules, IncidentRepository incidentRepository) {
        // Sorted by rule id so incident numbers come out in the same order on every run.
        this.rules = rules.stream().sorted(Comparator.comparing(CorrelationRule::ruleId)).toList();
        this.incidentRepository = incidentRepository;
    }

    public List<Incident> correlate(Long caseId, List<Finding> findings, Map<Long, CloudEvent> eventsById) {
        List<CorrelatedFinding> input = findings.stream()
                .filter(f -> eventsById.containsKey(f.getEventId()))
                .map(f -> new CorrelatedFinding(f, eventsById.get(f.getEventId())))
                .toList();

        List<Incident> incidents = new ArrayList<>();
        for (CorrelationRule rule : rules) {
            for (IncidentCandidate candidate : rule.correlate(input)) {
                Incident incident = incidentRepository.save(new Incident(caseId, candidate.classification(),
                        candidate.severity(), candidate.confidence(), candidate.principal(), candidate.reason()));
                incident.setIncidentNumber(String.format("INC-%03d", incident.getId()));
                candidate.linkedFindings().forEach(cf -> cf.finding().setIncidentId(incident.getId()));
                incidents.add(incident);
            }
        }
        return incidents;
    }
}
