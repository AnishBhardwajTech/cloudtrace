package com.cloudtrace.service;

import java.util.List;

import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.cloudtrace.dto.CreateCaseRequest;
import com.cloudtrace.exception.ResourceNotFoundException;
import com.cloudtrace.model.InvestigationCase;
import com.cloudtrace.repository.InvestigationCaseRepository;

/**
 * Business logic for investigation cases: creation, display-number assignment and lookup.
 */
@Service
public class CaseService {

    private final InvestigationCaseRepository caseRepository;

    public CaseService(InvestigationCaseRepository caseRepository) {
        this.caseRepository = caseRepository;
    }

    @Transactional
    public InvestigationCase createCase(CreateCaseRequest request) {
        InvestigationCase investigationCase = new InvestigationCase(
                request.caseName().trim(),
                request.investigator().trim(),
                trimToNull(request.region()),
                trimToNull(request.suspectedUser()));

        // Save first so the database assigns the numeric id, then derive CASE-001 from it.
        InvestigationCase saved = caseRepository.save(investigationCase);
        saved.setCaseNumber(String.format("CASE-%03d", saved.getId()));
        return saved;
    }

    /**
     * Used by later stages (evidence upload, events, analysis) to make sure a case exists.
     */
    @Transactional(readOnly = true)
    public InvestigationCase getCase(Long caseId) {
        return caseRepository.findById(caseId)
                .orElseThrow(() -> new ResourceNotFoundException("Case " + caseId + " does not exist."));
    }

    /** Stage 15: all cases, newest first, for the dashboard's case list. */
    @Transactional(readOnly = true)
    public List<InvestigationCase> listCases() {
        return caseRepository.findAll(Sort.by(Sort.Direction.DESC, "id"));
    }

    private static String trimToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }
}
