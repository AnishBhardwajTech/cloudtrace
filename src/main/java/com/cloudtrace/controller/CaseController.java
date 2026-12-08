package com.cloudtrace.controller;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.cloudtrace.dto.CaseResponse;
import com.cloudtrace.dto.CreateCaseRequest;
import com.cloudtrace.model.InvestigationCase;
import com.cloudtrace.service.CaseService;

import jakarta.validation.Valid;

/**
 * REST endpoints for investigation cases: create (Stage 3), list and get one (Stage 15, dashboard).
 */
@RestController
@RequestMapping("/api/cases")
public class CaseController {

    private final CaseService caseService;

    public CaseController(CaseService caseService) {
        this.caseService = caseService;
    }

    @PostMapping
    public ResponseEntity<CaseResponse> createCase(@Valid @RequestBody CreateCaseRequest request) {
        InvestigationCase created = caseService.createCase(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(CaseResponse.from(created));
    }

    @GetMapping
    public List<CaseResponse> listCases() {
        return caseService.listCases().stream().map(CaseResponse::from).toList();
    }

    @GetMapping("/{caseId}")
    public CaseResponse getCase(@PathVariable Long caseId) {
        return CaseResponse.from(caseService.getCase(caseId));
    }
}
