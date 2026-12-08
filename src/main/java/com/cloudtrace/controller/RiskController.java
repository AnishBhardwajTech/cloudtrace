package com.cloudtrace.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.cloudtrace.dto.MitreMappingResponse;
import com.cloudtrace.dto.RiskResponse;
import com.cloudtrace.service.RiskService;

/**
 * Case risk score (Stage 10) and the rule-to-ATT&CK mapping.
 */
@RestController
@RequestMapping("/api")
public class RiskController {

    private final RiskService riskService;

    public RiskController(RiskService riskService) {
        this.riskService = riskService;
    }

    @GetMapping("/cases/{caseId}/risk")
    public RiskResponse risk(@PathVariable Long caseId) {
        return riskService.risk(caseId);
    }

    @GetMapping("/mitre/mapping")
    public MitreMappingResponse mapping() {
        return riskService.mapping();
    }
}
