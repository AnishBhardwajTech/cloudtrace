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
 * A probable incident reconstructed by correlating several related findings. Linked findings
 * point back here through Finding.incidentId. It is an interpretation for investigator review,
 * not a confirmed attack.
 */
@Entity
@Table(name = "incident", indexes = @Index(name = "idx_incident_case", columnList = "caseId"))
public class Incident {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Display number such as INC-001, derived from the database id. */
    @Column(length = 20)
    private String incidentNumber;

    @Column(nullable = false)
    private Long caseId;

    @Column(nullable = false, length = 100)
    private String classification;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Severity severity;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Confidence confidence;

    @Column(nullable = false, length = 200)
    private String principal;

    @Column(nullable = false, length = 2000)
    private String reason;

    @Column(nullable = false)
    private Instant createdAt;

    protected Incident() {
        // Required by JPA
    }

    public Incident(Long caseId, String classification, Severity severity, Confidence confidence, String principal,
                    String reason) {
        this.caseId = caseId;
        this.classification = classification;
        this.severity = severity;
        this.confidence = confidence;
        this.principal = principal;
        this.reason = reason;
        this.createdAt = Instant.now();
    }

    public Long getId() {
        return id;
    }

    public String getIncidentNumber() {
        return incidentNumber;
    }

    public void setIncidentNumber(String incidentNumber) {
        this.incidentNumber = incidentNumber;
    }

    public Long getCaseId() {
        return caseId;
    }

    public String getClassification() {
        return classification;
    }

    public Severity getSeverity() {
        return severity;
    }

    public Confidence getConfidence() {
        return confidence;
    }

    public String getPrincipal() {
        return principal;
    }

    public String getReason() {
        return reason;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
