package com.cloudtrace.controller;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.cloudtrace.aws.AwsAcquisitionService;
import com.cloudtrace.dto.AwsAcquisitionRequest;
import com.cloudtrace.dto.AwsStatusResponse;
import com.cloudtrace.dto.EvidenceResponse;

/**
 * Live AWS acquisition (Stage 13). Disabled by default; see GET /api/aws/status.
 */
@RestController
@RequestMapping("/api")
public class AwsController {

    private final AwsAcquisitionService acquisitionService;

    public AwsController(AwsAcquisitionService acquisitionService) {
        this.acquisitionService = acquisitionService;
    }

    @GetMapping("/aws/status")
    public AwsStatusResponse status() {
        return acquisitionService.status();
    }

    @PostMapping("/cases/{caseId}/acquisitions/cloudtrail")
    @ResponseStatus(HttpStatus.CREATED)
    public EvidenceResponse acquire(@PathVariable Long caseId, @RequestBody AwsAcquisitionRequest request) {
        return acquisitionService.acquire(caseId, request);
    }
}
