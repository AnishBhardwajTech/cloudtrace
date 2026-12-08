package com.cloudtrace.controller;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import com.cloudtrace.dto.EvidenceResponse;
import com.cloudtrace.dto.VerificationResponse;
import com.cloudtrace.service.EvidenceService;

/**
 * Endpoints for evidence acquisition and integrity verification.
 */
@RestController
@RequestMapping("/api")
public class EvidenceController {

    private final EvidenceService evidenceService;

    public EvidenceController(EvidenceService evidenceService) {
        this.evidenceService = evidenceService;
    }

    @PostMapping(path = "/cases/{caseId}/evidence", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<EvidenceResponse> upload(@PathVariable Long caseId,
                                                   @RequestParam("file") MultipartFile file) {
        return ResponseEntity.status(HttpStatus.CREATED).body(evidenceService.acquire(caseId, file));
    }

    @GetMapping("/cases/{caseId}/evidence")
    public List<EvidenceResponse> list(@PathVariable Long caseId) {
        return evidenceService.list(caseId);
    }

    @PostMapping("/evidence/{evidenceId}/verify")
    public VerificationResponse verify(@PathVariable Long evidenceId) {
        return evidenceService.verify(evidenceId);
    }
}
