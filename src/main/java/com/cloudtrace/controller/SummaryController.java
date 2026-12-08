package com.cloudtrace.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.cloudtrace.dto.SummaryResponse;
import com.cloudtrace.service.SummaryService;

/**
 * Case-level summary statistics.
 */
@RestController
@RequestMapping("/api/cases/{caseId}")
public class SummaryController {

    private final SummaryService summaryService;

    public SummaryController(SummaryService summaryService) {
        this.summaryService = summaryService;
    }

    @GetMapping("/summary")
    public SummaryResponse summary(@PathVariable Long caseId) {
        return summaryService.summary(caseId);
    }
}
