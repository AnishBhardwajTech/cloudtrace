package com.cloudtrace.model;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

/**
 * A normalized, provider-neutral event derived from one raw log record. Detection and
 * correlation work only with this model, never with raw CloudTrail JSON.
 */
@Entity
@Table(name = "cloud_event", indexes = {
        @Index(name = "idx_event_case_time", columnList = "caseId, timestamp"),
        @Index(name = "idx_event_evidence", columnList = "evidenceId")
})
public class CloudEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Long caseId;

    @Column(nullable = false)
    private Long evidenceId;

    /** Event time in UTC. */
    @Column(nullable = false)
    private Instant timestamp;

    @Column(nullable = false, length = 20)
    private String provider;

    @Column(nullable = false, length = 30)
    private String sourceType;

    /** Normalized service name: IAM, EC2, S3, CloudTrail, STS, SignIn, ... */
    @Column(length = 50)
    private String service;

    /** API action, e.g. CreateAccessKey. */
    @Column(nullable = false, length = 100)
    private String action;

    @Column(length = 200)
    private String principal;

    @Column(length = 100)
    private String sourceIp;

    @Column(length = 30)
    private String region;

    @Column(length = 500)
    private String resource;

    /**
     * requestParameters of the original record, kept as a JSON string. Declared as "text" rather
     * than @Lob: PostgreSQL would store a @Lob as a separate large object. H2 accepts "text" too.
     */
    @Column(columnDefinition = "text")
    private String requestParameters;

    /** Position of the source record in the evidence file's Records array (0-based). */
    @Column(nullable = false)
    private Integer rawEventIndex;

    protected CloudEvent() {
        // Required by JPA
    }

    public CloudEvent(Long caseId, Long evidenceId, Instant timestamp, String provider, String sourceType,
                      String service, String action, String principal, String sourceIp, String region,
                      String resource, String requestParameters, Integer rawEventIndex) {
        this.caseId = caseId;
        this.evidenceId = evidenceId;
        this.timestamp = timestamp;
        this.provider = provider;
        this.sourceType = sourceType;
        this.service = service;
        this.action = action;
        this.principal = principal;
        this.sourceIp = sourceIp;
        this.region = region;
        this.resource = resource;
        this.requestParameters = requestParameters;
        this.rawEventIndex = rawEventIndex;
    }

    public Long getId() {
        return id;
    }

    public Long getCaseId() {
        return caseId;
    }

    public Long getEvidenceId() {
        return evidenceId;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public String getProvider() {
        return provider;
    }

    public String getSourceType() {
        return sourceType;
    }

    public String getService() {
        return service;
    }

    public String getAction() {
        return action;
    }

    public String getPrincipal() {
        return principal;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getRegion() {
        return region;
    }

    public String getResource() {
        return resource;
    }

    public String getRequestParameters() {
        return requestParameters;
    }

    public Integer getRawEventIndex() {
        return rawEventIndex;
    }
}
