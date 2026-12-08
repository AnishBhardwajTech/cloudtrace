package com.cloudtrace.service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.cloudtrace.detection.MitreCatalog;
import com.cloudtrace.dto.IncidentResponse;
import com.cloudtrace.dto.RiskResponse;
import com.cloudtrace.dto.SummaryResponse;
import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Evidence;
import com.cloudtrace.model.Finding;
import com.cloudtrace.model.IntegrityStatus;
import com.cloudtrace.model.InvestigationCase;
import com.cloudtrace.model.Severity;
import com.cloudtrace.repository.CloudEventRepository;
import com.cloudtrace.repository.EvidenceRepository;
import com.cloudtrace.repository.FindingRepository;

/**
 * Builds case-level statistics from what is already stored. Read-only: it never runs analysis
 * or re-verifies evidence, so the numbers reflect the last analyze and verify calls.
 */
@Service
public class SummaryService {

    private final CaseService caseService;
    private final EvidenceRepository evidenceRepository;
    private final CloudEventRepository eventRepository;
    private final FindingRepository findingRepository;
    private final AnalysisService analysisService;
    private final RiskService riskService;

    public SummaryService(CaseService caseService, EvidenceRepository evidenceRepository,
                          CloudEventRepository eventRepository, FindingRepository findingRepository,
                          AnalysisService analysisService, RiskService riskService) {
        this.caseService = caseService;
        this.evidenceRepository = evidenceRepository;
        this.eventRepository = eventRepository;
        this.findingRepository = findingRepository;
        this.analysisService = analysisService;
        this.riskService = riskService;
    }

    @Transactional(readOnly = true)
    public SummaryResponse summary(Long caseId) {
        InvestigationCase c = caseService.getCase(caseId);

        List<Evidence> evidence = evidenceRepository.findByCaseIdOrderByIdAsc(caseId);
        Map<String, Long> integrity = new LinkedHashMap<>();
        for (IntegrityStatus s : IntegrityStatus.values()) {
            integrity.put(s.name(), evidence.stream().filter(e -> e.getIntegrityStatus() == s).count());
        }

        long eventCount = eventRepository.countByCaseId(caseId);
        List<Finding> findings = findingRepository.findByCaseIdOrderByIdAsc(caseId);

        // Suspicious events: distinct events referenced by at least one finding.
        Set<Long> suspiciousIds = findings.stream().map(Finding::getEventId).collect(Collectors.toSet());
        List<CloudEvent> suspicious = eventRepository.findAllById(suspiciousIds);
        Map<Long, CloudEvent> eventsById = suspicious.stream()
                .collect(Collectors.toMap(CloudEvent::getId, Function.identity()));

        Map<String, Long> severity = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            severity.put(s.name(), findings.stream().filter(f -> f.getSeverity() == s).count());
        }

        List<String> services = suspicious.stream().map(CloudEvent::getService).filter(Objects::nonNull)
                .distinct().sorted().toList();

        List<IncidentResponse> incidents = analysisService.incidents(caseId);

        // Suspected principal: the principal of the most severe incident; otherwise the principal
        // with the most findings; otherwise none. The value typed into the case is reported separately.
        String principal = null;
        String basis;
        IncidentResponse top = incidents.stream()
                .max(Comparator.comparingInt((IncidentResponse i) -> Severity.valueOf(i.severity()).ordinal())
                        .thenComparing(IncidentResponse::id, Comparator.reverseOrder()))
                .orElse(null);
        if (top != null) {
            principal = top.principal();
            basis = "Principal of incident " + top.incidentNumber() + " (" + top.severity() + ")";
        } else if (!findings.isEmpty()) {
            Map<String, Long> perPrincipal = findings.stream()
                    .map(f -> eventsById.get(f.getEventId()))
                    .filter(Objects::nonNull)
                    .collect(Collectors.groupingBy(CloudEvent::getPrincipal, LinkedHashMap::new, Collectors.counting()));
            principal = perPrincipal.entrySet().stream().max(Map.Entry.comparingByValue())
                    .map(Map.Entry::getKey).orElse(null);
            basis = principal == null ? "No findings with resolvable events"
                    : "Principal with the most findings (no incident)";
        } else {
            basis = "No findings yet; run POST /api/cases/" + caseId + "/analyze";
        }

        List<String> notes = new ArrayList<>();
        notes.add("Integrity counts show the last recorded status; call POST /api/evidence/{id}/verify to re-check.");
        notes.add("Counts reflect the last analysis run; re-run POST /analyze after uploading new evidence.");
        notes.add("Incidents are probable, rule-based correlations for investigator review, not proof of an attack.");
        notes.add("Evidence in this prototype is synthetic (CloudTrail-compatible JSON and VPC Flow Log format), "
                + "not genuine AWS evidence.");
        notes.add("Risk scores rank what to review first; see GET /api/cases/" + caseId + "/risk for the formula.");
        notes.add("MITRE ATT&CK mappings were checked on attack.mitre.org (" + MitreCatalog.ATTACK_VERSION + ").");

        RiskResponse risk = riskService.risk(caseId);

        return new SummaryResponse(c.getId(), c.getCaseNumber(), c.getCaseName(), c.getInvestigator(),
                c.getStatus().name(), Instant.now(), evidence.size(), integrity, eventCount, suspiciousIds.size(),
                findings.size(), severity, principal, basis, c.getSuspectedUser(), services, incidents.size(),
                incidents, risk.riskScore(), risk.riskLevel(), risk.basis(), risk.findingRiskLevelCounts(),
                risk.tacticCoverage().stream().map(RiskResponse.TacticCoverage::tactic).toList(), notes);
    }
}
