package com.cloudtrace.model;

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
 * One suspicious event identified by one detection rule. Provenance: eventId points to the
 * normalized CloudEvent, evidenceId to the preserved file and its SHA-256. incidentId is set
 * later by correlation (Stage 7) and is null until then.
 */
@Entity
@Table(name = "finding", indexes = {
        @Index(name = "idx_finding_case", columnList = "caseId"),
        @Index(name = "idx_finding_incident", columnList = "incidentId")
})
public class Finding {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Display number such as FND-001, derived from the database id. */
    @Column(length = 20)
    private String findingNumber;

    @Column(nullable = false)
    private Long caseId;

    @Column(nullable = false)
    private Long eventId;

    @Column(nullable = false)
    private Long evidenceId;

    private Long incidentId;

    @Column(nullable = false, length = 20)
    private String ruleId;

    @Column(nullable = false, length = 150)
    private String title;

    @Column(nullable = false, length = 500)
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Severity severity;

    /** Candidate technique name, or TO_VERIFY until checked on attack.mitre.org. */
    @Column(length = 150)
    private String mitreTechnique;

    /** Candidate technique ID such as T1098.001, or null when no mapping is established. */
    @Column(length = 20)
    private String mitreTechniqueId;

    /** Evidence-based explanation of why the rule fired. */
    @Column(nullable = false, length = 1000)
    private String reason;

    protected Finding() {
        // Required by JPA
    }

    public Finding(Long caseId, Long eventId, Long evidenceId, String ruleId, String title, String description,
                   Severity severity, String mitreTechnique, String mitreTechniqueId, String reason) {
        this.caseId = caseId;
        this.eventId = eventId;
        this.evidenceId = evidenceId;
        this.ruleId = ruleId;
        this.title = title;
        this.description = description;
        this.severity = severity;
        this.mitreTechnique = mitreTechnique;
        this.mitreTechniqueId = mitreTechniqueId;
        this.reason = reason;
    }

    public Long getId() {
        return id;
    }

    public String getFindingNumber() {
        return findingNumber;
    }

    public void setFindingNumber(String findingNumber) {
        this.findingNumber = findingNumber;
    }

    public Long getCaseId() {
        return caseId;
    }

    public Long getEventId() {
        return eventId;
    }

    public Long getEvidenceId() {
        return evidenceId;
    }

    public Long getIncidentId() {
        return incidentId;
    }

    public void setIncidentId(Long incidentId) {
        this.incidentId = incidentId;
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getTitle() {
        return title;
    }

    public String getDescription() {
        return description;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getMitreTechnique() {
        return mitreTechnique;
    }

    public String getMitreTechniqueId() {
        return mitreTechniqueId;
    }

    public String getReason() {
        return reason;
    }
}
