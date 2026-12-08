package com.cloudtrace.service;

import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.cloudtrace.correlation.CorrelationService;
import com.cloudtrace.detection.MitreCatalog;
import com.cloudtrace.detection.MitreTechnique;
import com.cloudtrace.detection.RuleEngine;
import com.cloudtrace.detection.RuleMatch;
import com.cloudtrace.dto.AnalysisResponse;
import com.cloudtrace.dto.FindingResponse;
import com.cloudtrace.dto.IncidentResponse;
import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Evidence;
import com.cloudtrace.model.Finding;
import com.cloudtrace.model.Incident;
import com.cloudtrace.model.Severity;
import com.cloudtrace.repository.CloudEventRepository;
import com.cloudtrace.repository.EvidenceRepository;
import com.cloudtrace.repository.FindingRepository;
import com.cloudtrace.repository.IncidentRepository;
import com.cloudtrace.risk.RiskLevel;
import com.cloudtrace.risk.RiskScorer;

/**
 * Idempotent case analysis: delete the case's previous findings and incidents, re-run all
 * detection rules over the current normalized events, store the new findings, then correlate
 * them into probable incidents (Stage 7). Events and preserved evidence are never modified.
 * Also serves GET /findings and GET /incidents with full provenance, verified MITRE ATT&CK
 * tactics and risk scores (Stage 10; see RiskScorer for the formula).
 */
@Service
public class AnalysisService {

    private final CaseService caseService;
    private final CloudEventRepository eventRepository;
    private final EvidenceRepository evidenceRepository;
    private final FindingRepository findingRepository;
    private final IncidentRepository incidentRepository;
    private final RuleEngine ruleEngine;
    private final CorrelationService correlationService;

    public AnalysisService(CaseService caseService, CloudEventRepository eventRepository,
                           EvidenceRepository evidenceRepository, FindingRepository findingRepository,
                           IncidentRepository incidentRepository, RuleEngine ruleEngine,
                           CorrelationService correlationService) {
        this.caseService = caseService;
        this.eventRepository = eventRepository;
        this.evidenceRepository = evidenceRepository;
        this.findingRepository = findingRepository;
        this.incidentRepository = incidentRepository;
        this.ruleEngine = ruleEngine;
        this.correlationService = correlationService;
    }

    @Transactional
    public AnalysisResponse analyze(Long caseId) {
        caseService.getCase(caseId);

        // 1. Remove the previous run's results so repeated analysis never duplicates them.
        //    Findings go first because they reference incidents through incidentId.
        findingRepository.deleteByCaseId(caseId);
        incidentRepository.deleteByCaseId(caseId);

        // 2. Re-run every rule over the current normalized events (chronological order).
        List<CloudEvent> events =
                eventRepository.findByCaseIdOrderByTimestampAscEvidenceIdAscRawEventIndexAsc(caseId);
        List<Finding> findings = findingRepository.saveAll(ruleEngine.evaluate(events));
        findings.forEach(f -> f.setFindingNumber(String.format("FND-%03d", f.getId())));

        // 3. Correlate the stored findings into probable incidents and link them (Finding.incidentId).
        Map<Long, CloudEvent> eventsById = events.stream()
                .collect(Collectors.toMap(CloudEvent::getId, Function.identity()));
        List<Incident> incidents = correlationService.correlate(caseId, findings, eventsById);

        Map<String, Long> breakdown = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            breakdown.put(s.name(), findings.stream().filter(f -> f.getSeverity() == s).count());
        }
        return new AnalysisResponse(caseId, "COMPLETED", Instant.now(), events.size(), ruleEngine.ruleIds(),
                findings.size(), breakdown, incidents.size(),
                "Findings are event-level detections. Incidents are probable, rule-based correlations "
                        + "that require investigator review; they do not prove malicious intent.");
    }

    @Transactional(readOnly = true)
    public List<IncidentResponse> incidents(Long caseId) {
        caseService.getCase(caseId);
        List<Incident> incidents = incidentRepository.findByCaseIdOrderByIdAsc(caseId);
        List<Finding> linked = findingRepository.findByCaseIdOrderByIdAsc(caseId).stream()
                .filter(f -> f.getIncidentId() != null)
                .toList();

        Map<Long, CloudEvent> events = eventRepository.findAllById(
                        linked.stream().map(Finding::getEventId).distinct().toList()).stream()
                .collect(Collectors.toMap(CloudEvent::getId, Function.identity()));
        Map<Long, Evidence> evidence = evidenceRepository.findAllById(
                        linked.stream().map(Finding::getEvidenceId).distinct().toList()).stream()
                .collect(Collectors.toMap(Evidence::getId, Function.identity()));

        return incidents.stream().map(i -> {
            List<IncidentResponse.LinkedFinding> items = linked.stream()
                    .filter(f -> i.getId().equals(f.getIncidentId()))
                    .map(f -> toLinked(f, events.get(f.getEventId()), evidence.get(f.getEvidenceId())))
                    .sorted(Comparator.comparing(IncidentResponse.LinkedFinding::timestamp,
                                    Comparator.nullsLast(Comparator.naturalOrder()))
                            .thenComparing(IncidentResponse.LinkedFinding::findingId))
                    .toList();
            Instant first = items.stream().map(IncidentResponse.LinkedFinding::timestamp)
                    .filter(t -> t != null).min(Comparator.naturalOrder()).orElse(null);
            Instant last = items.stream().map(IncidentResponse.LinkedFinding::timestamp)
                    .filter(t -> t != null).max(Comparator.naturalOrder()).orElse(null);
            List<MitreTechnique> techniques = items.stream()
                    .map(f -> MitreCatalog.byId(f.mitreTechniqueId())).filter(Objects::nonNull).distinct().toList();
            List<String> tactics = MitreCatalog.sortTactics(
                    techniques.stream().flatMap(t -> t.tactics().stream()).toList());
            int score = RiskScorer.incidentScore(
                    items.stream().map(IncidentResponse.LinkedFinding::riskScore).toList(), i.getConfidence(),
                    tactics.size());
            return new IncidentResponse(i.getId(), i.getIncidentNumber(), i.getCaseId(), i.getClassification(),
                    i.getSeverity().name(), i.getConfidence().name(), IncidentResponse.CONFIDENCE_NOTE,
                    i.getPrincipal(), i.getReason(), first, last, i.getCreatedAt(), IncidentResponse.STATUS, items,
                    score, RiskLevel.fromScore(score).name(), tactics, techniques);
        }).toList();
    }

    private static IncidentResponse.LinkedFinding toLinked(Finding f, CloudEvent e, Evidence ev) {
        return new IncidentResponse.LinkedFinding(
                f.getId(), f.getFindingNumber(), f.getRuleId(), f.getTitle(), f.getSeverity().name(),
                e == null ? null : e.getTimestamp(),
                f.getEventId(),
                e == null ? null : e.getRawEventIndex(),
                f.getEvidenceId(),
                ev == null ? null : ev.getEvidenceNumber(),
                ev == null ? null : ev.getSha256(),
                f.getMitreTechniqueId(),
                riskScore(f));
    }

    /** Finding risk score: severity base, plus a bonus when correlation linked it to an incident. */
    static int riskScore(Finding f) {
        return RiskScorer.findingScore(f.getSeverity(), f.getIncidentId() != null);
    }

    @Transactional(readOnly = true)
    public List<FindingResponse> findings(Long caseId) {
        caseService.getCase(caseId);
        List<Finding> findings = findingRepository.findByCaseIdOrderByIdAsc(caseId);

        Map<Long, CloudEvent> events = eventRepository.findAllById(
                        findings.stream().map(Finding::getEventId).distinct().toList()).stream()
                .collect(Collectors.toMap(CloudEvent::getId, Function.identity()));
        Map<Long, Evidence> evidence = evidenceRepository.findAllById(
                        findings.stream().map(Finding::getEvidenceId).distinct().toList()).stream()
                .collect(Collectors.toMap(Evidence::getId, Function.identity()));

        return findings.stream()
                .map(f -> toResponse(f, events.get(f.getEventId()), evidence.get(f.getEvidenceId())))
                .sorted(Comparator.comparing(FindingResponse::timestamp, Comparator.nullsLast(Comparator.naturalOrder()))
                        .thenComparing(FindingResponse::id))
                .toList();
    }

    private static FindingResponse toResponse(Finding f, CloudEvent e, Evidence ev) {
        MitreTechnique technique = MitreCatalog.byId(f.getMitreTechniqueId());
        String mitreStatus;
        if (f.getMitreTechniqueId() == null) {
            mitreStatus = "No mapping";
        } else if (RuleMatch.TO_VERIFY.equals(f.getMitreTechnique()) || technique == null) {
            mitreStatus = "Candidate only; TO_VERIFY (stored by an earlier stage: re-run POST /analyze)";
        } else {
            mitreStatus = "VERIFIED on attack.mitre.org (" + MitreCatalog.ATTACK_VERSION + ", checked "
                    + MitreCatalog.CHECKED_ON + ")";
        }
        int score = riskScore(f);
        return new FindingResponse(
                f.getId(), f.getFindingNumber(), f.getRuleId(), f.getTitle(), f.getSeverity().name(),
                f.getDescription(), f.getReason(),
                e == null ? null : e.getTimestamp(),
                e == null ? null : e.getPrincipal(),
                e == null ? null : e.getService(),
                e == null ? null : e.getAction(),
                e == null ? null : e.getSourceIp(),
                e == null ? null : e.getResource(),
                f.getEventId(),
                e == null ? null : e.getRawEventIndex(),
                f.getEvidenceId(),
                ev == null ? null : ev.getEvidenceNumber(),
                ev == null ? null : ev.getSha256(),
                f.getIncidentId(),
                f.getMitreTechniqueId(), f.getMitreTechnique(), mitreStatus,
                technique == null ? List.of() : technique.tactics(),
                technique == null ? null : technique.url(),
                score, RiskLevel.fromScore(score).name());
    }
}
