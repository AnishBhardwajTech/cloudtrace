package com.cloudtrace.controller;

import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.cloudtrace.dto.AnalysisResponse;
import com.cloudtrace.dto.FindingResponse;
import com.cloudtrace.dto.IncidentResponse;
import com.cloudtrace.service.AnalysisService;

/**
 * Endpoints for running analysis on a case and reading its findings and incidents.
 */
@RestController
@RequestMapping("/api/cases/{caseId}")
public class AnalysisController {

    private final AnalysisService analysisService;

    public AnalysisController(AnalysisService analysisService) {
        this.analysisService = analysisService;
    }

    @PostMapping("/analyze")
    public AnalysisResponse analyze(@PathVariable Long caseId) {
        return analysisService.analyze(caseId);
    }

    @GetMapping("/findings")
    public List<FindingResponse> findings(@PathVariable Long caseId) {
        return analysisService.findings(caseId);
    }

    @GetMapping("/incidents")
    public List<IncidentResponse> incidents(@PathVariable Long caseId) {
        return analysisService.incidents(caseId);
    }
}
