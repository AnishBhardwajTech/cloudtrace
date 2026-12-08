package com.cloudtrace.controller;

import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.cloudtrace.report.ReportDocument;
import com.cloudtrace.report.ReportService;

/**
 * PDF forensic report download (Stage 12). The SHA-256 of the exact bytes sent is returned in
 * the X-Report-SHA256 header so the saved copy can be checked later.
 */
@RestController
@RequestMapping("/api/cases/{caseId}")
public class ReportController {

    public static final String SHA256_HEADER = "X-Report-SHA256";

    private final ReportService reportService;

    public ReportController(ReportService reportService) {
        this.reportService = reportService;
    }

    @GetMapping("/report.pdf")
    public ResponseEntity<byte[]> report(@PathVariable Long caseId) {
        ReportDocument report = reportService.generate(caseId);
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(report.fileName()).build().toString())
                .header(SHA256_HEADER, report.sha256())
                .header(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, SHA256_HEADER)
                .body(report.content());
    }
}
