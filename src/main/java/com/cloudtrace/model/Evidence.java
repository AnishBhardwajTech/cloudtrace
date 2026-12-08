package com.cloudtrace.model;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

/**
 * Metadata for one preserved evidence artifact. The original file itself lives under the
 * evidence store; this row records where, when, and its SHA-256 at acquisition time.
 */
@Entity
@Table(name = "evidence", indexes = @Index(name = "idx_evidence_case", columnList = "caseId"))
public class Evidence {

    public static final String TYPE_CLOUDTRAIL_JSON = "CLOUDTRAIL_JSON";
    /** Stage 11: AWS VPC Flow Logs, default (version 2) space-separated text format. */
    public static final String TYPE_VPC_FLOW_LOG = "VPC_FLOW_LOG";
    public static final String MODE_FILE_IMPORT = "FILE_IMPORT";
    /** Stage 13: retrieved by CloudTrace itself through the AWS API (CloudTrail LookupEvents). */
    public static final String MODE_AWS_API = "AWS_API";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Display number such as EVD-001, derived from the database id. */
    @Column(unique = true, length = 20)
    private String evidenceNumber;

    @Column(nullable = false)
    private Long caseId;

    /** Original upload name, kept as metadata only. Never used to build a filesystem path. */
    @Column(nullable = false, length = 255)
    private String fileName;

    @Column(nullable = false, length = 40)
    private String evidenceType;

    @Column(nullable = false, length = 20)
    private String acquisitionMode;

    @Column(nullable = false)
    private Instant acquiredAt;

    /** Lowercase hex SHA-256 of the stored file, computed at acquisition. */
    @Column(nullable = false, length = 64)
    private String sha256;

    /** Size of the stored file in bytes, recorded at acquisition. */
    private Long sizeBytes;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private IntegrityStatus integrityStatus;

    /** Path of the preserved file relative to the evidence store root, e.g. case-1/<uuid>.json. */
    @Column(nullable = false, length = 300)
    private String rawFilePath;

    /** Stage 13: how API-acquired evidence was obtained (API, region, time range, pages). Null for uploads. */
    @Column(length = 500)
    private String sourceDetail;

    protected Evidence() {
        // Required by JPA
    }

    public Evidence(Long caseId, String fileName, String sha256, Long sizeBytes, String rawFilePath,
                    Instant acquiredAt) {
        this(caseId, fileName, TYPE_CLOUDTRAIL_JSON, sha256, sizeBytes, rawFilePath, acquiredAt);
    }

    public Evidence(Long caseId, String fileName, String evidenceType, String sha256, Long sizeBytes,
                    String rawFilePath, Instant acquiredAt) {
        this.caseId = caseId;
        this.fileName = fileName;
        this.evidenceType = evidenceType;
        this.acquisitionMode = MODE_FILE_IMPORT;
        this.acquiredAt = acquiredAt;
        this.sha256 = sha256;
        this.sizeBytes = sizeBytes;
        this.integrityStatus = IntegrityStatus.PRESERVED;
        this.rawFilePath = rawFilePath;
    }

    public Long getId() {
        return id;
    }

    public String getEvidenceNumber() {
        return evidenceNumber;
    }

    public void setEvidenceNumber(String evidenceNumber) {
        this.evidenceNumber = evidenceNumber;
    }

    public Long getCaseId() {
        return caseId;
    }

    public String getFileName() {
        return fileName;
    }

    public String getEvidenceType() {
        return evidenceType;
    }

    public String getAcquisitionMode() {
        return acquisitionMode;
    }

    public Instant getAcquiredAt() {
        return acquiredAt;
    }

    public String getSha256() {
        return sha256;
    }

    public Long getSizeBytes() {
        return sizeBytes;
    }

    public IntegrityStatus getIntegrityStatus() {
        return integrityStatus;
    }

    public void setIntegrityStatus(IntegrityStatus integrityStatus) {
        this.integrityStatus = integrityStatus;
    }

    public String getRawFilePath() {
        return rawFilePath;
    }

    /** Set once, right after creation, for evidence acquired through the AWS API. */
    public void markApiAcquired(String sourceDetail) {
        this.acquisitionMode = MODE_AWS_API;
        this.sourceDetail = sourceDetail;
    }

    public String getSourceDetail() {
        return sourceDetail;
    }
}
