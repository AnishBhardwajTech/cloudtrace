package com.cloudtrace.service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.cloudtrace.detection.MitreCatalog;
import com.cloudtrace.detection.MitreTechnique;
import com.cloudtrace.dto.FindingResponse;
import com.cloudtrace.dto.IncidentResponse;
import com.cloudtrace.dto.MitreMappingResponse;
import com.cloudtrace.dto.RiskResponse;
import com.cloudtrace.model.InvestigationCase;
import com.cloudtrace.risk.RiskLevel;
import com.cloudtrace.risk.RiskScorer;

/**
 * Case-level risk (Stage 10). Read-only: it reuses the finding and incident views from
 * AnalysisService, which already carry their scores, and never re-runs analysis.
 */
@Service
public class RiskService {

    private final CaseService caseService;
    private final AnalysisService analysisService;

    public RiskService(CaseService caseService, AnalysisService analysisService) {
        this.caseService = caseService;
        this.analysisService = analysisService;
    }

    @Transactional(readOnly = true)
    public RiskResponse risk(Long caseId) {
        InvestigationCase c = caseService.getCase(caseId);
        List<FindingResponse> findings = analysisService.findings(caseId);
        List<IncidentResponse> incidents = analysisService.incidents(caseId);

        int score = RiskScorer.caseScore(
                incidents.stream().map(IncidentResponse::riskScore).toList(),
                findings.stream().map(FindingResponse::riskScore).toList());

        List<RiskResponse.IncidentRisk> incidentRisks = incidents.stream()
                .map(i -> new RiskResponse.IncidentRisk(i.incidentNumber(), i.classification(), i.principal(),
                        i.confidence(), i.tactics(), i.riskScore(), i.riskLevel()))
                .sorted(Comparator.comparingInt(RiskResponse.IncidentRisk::riskScore).reversed())
                .toList();
        List<RiskResponse.FindingRisk> findingRisks = findings.stream()
                .map(f -> new RiskResponse.FindingRisk(f.findingNumber(), f.ruleId(), f.title(), f.severity(),
                        f.incidentId() != null, f.principal(), f.timestamp(), f.mitreTechniqueId(),
                        f.riskScore(), f.riskLevel()))
                .sorted(Comparator.comparingInt(RiskResponse.FindingRisk::riskScore).reversed()
                        .thenComparing(RiskResponse.FindingRisk::timestamp,
                                Comparator.nullsLast(Comparator.naturalOrder())))
                .toList();

        return new RiskResponse(c.getId(), c.getCaseNumber(), Instant.now(), score,
                RiskLevel.fromScore(score).name(), basis(caseId, incidentRisks, findingRisks),
                levelCounts(findings), incidentRisks, findingRisks, tacticCoverage(findings),
                MitreCatalog.ATTACK_VERSION, MitreCatalog.CHECKED_ON, RiskScorer.FORMULA);
    }

    /** Number of findings in each risk level, always listing every level. */
    static Map<String, Long> levelCounts(List<FindingResponse> findings) {
        Map<String, Long> counts = new LinkedHashMap<>();
        for (RiskLevel level : RiskLevel.values()) {
            counts.put(level.name(), findings.stream().filter(f -> level.name().equals(f.riskLevel())).count());
        }
        return counts;
    }

    /** ATT&CK tactics observed in the case's findings, in matrix order. */
    static List<RiskResponse.TacticCoverage> tacticCoverage(List<FindingResponse> findings) {
        Map<String, List<String>> techniques = new LinkedHashMap<>();
        Map<String, List<String>> findingNumbers = new LinkedHashMap<>();
        for (FindingResponse f : findings) {
            MitreTechnique t = MitreCatalog.byId(f.mitreTechniqueId());
            for (String tactic : f.mitreTactics()) {
                List<String> ts = techniques.computeIfAbsent(tactic, k -> new ArrayList<>());
                String label = t == null ? f.mitreTechniqueId() : t.id() + " " + t.name();
                if (!ts.contains(label)) {
                    ts.add(label);
                }
                findingNumbers.computeIfAbsent(tactic, k -> new ArrayList<>()).add(f.findingNumber());
            }
        }
        return MitreCatalog.sortTactics(techniques.keySet()).stream()
                .map(tactic -> new RiskResponse.TacticCoverage(tactic, techniques.get(tactic), findingNumbers.get(tactic)))
                .toList();
    }

    private static String basis(Long caseId, List<RiskResponse.IncidentRisk> incidents,
                                List<RiskResponse.FindingRisk> findings) {
        if (findings.isEmpty()) {
            return "No findings yet; run POST /api/cases/" + caseId + "/analyze";
        }
        RiskResponse.IncidentRisk topIncident = incidents.isEmpty() ? null : incidents.get(0);
        RiskResponse.FindingRisk topFinding = findings.get(0);
        if (topIncident != null && topIncident.riskScore() >= topFinding.riskScore()) {
            return "Highest score: incident " + topIncident.incidentNumber() + " (" + topIncident.classification()
                    + ", " + topIncident.riskScore() + ")";
        }
        return "Highest score: finding " + topFinding.findingNumber() + " (" + topFinding.title() + ", "
                + topFinding.riskScore() + ")";
    }

    public MitreMappingResponse mapping() {
        List<MitreMappingResponse.RuleMapping> rules = MitreCatalog.byRule().entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .map(e -> new MitreMappingResponse.RuleMapping(e.getKey(), e.getValue()))
                .toList();
        return new MitreMappingResponse(MitreCatalog.ATTACK_VERSION, MitreCatalog.CHECKED_ON, rules,
                "Each technique was checked by hand on attack.mitre.org. previousId is the ID before ATT&CK v19.");
    }
}
