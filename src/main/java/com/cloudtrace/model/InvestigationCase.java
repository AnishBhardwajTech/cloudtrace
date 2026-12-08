package com.cloudtrace.model;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * An investigation case: the container that evidence, events, findings and incidents belong to.
 */
@Entity
@Table(name = "investigation_case")
public class InvestigationCase {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Human-readable display number such as CASE-001, derived from the database id. */
    @Column(unique = true, length = 20)
    private String caseNumber;

    @Column(nullable = false, length = 200)
    private String caseName;

    @Column(nullable = false, length = 100)
    private String investigator;

    @Column(length = 30)
    private String region;

    @Column(length = 100)
    private String suspectedUser;

    @Column(nullable = false)
    private Instant createdAt;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private CaseStatus status;

    protected InvestigationCase() {
        // Required by JPA
    }

    public InvestigationCase(String caseName, String investigator, String region, String suspectedUser) {
        this.caseName = caseName;
        this.investigator = investigator;
        this.region = region;
        this.suspectedUser = suspectedUser;
        this.createdAt = Instant.now();
        this.status = CaseStatus.OPEN;
    }

    public Long getId() {
        return id;
    }

    public String getCaseNumber() {
        return caseNumber;
    }

    public void setCaseNumber(String caseNumber) {
        this.caseNumber = caseNumber;
    }

    public String getCaseName() {
        return caseName;
    }

    public String getInvestigator() {
        return investigator;
    }

    public String getRegion() {
        return region;
    }

    public String getSuspectedUser() {
        return suspectedUser;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public CaseStatus getStatus() {
        return status;
    }

    public void setStatus(CaseStatus status) {
        this.status = status;
    }
}
