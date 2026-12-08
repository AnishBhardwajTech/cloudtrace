package com.cloudtrace.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import com.cloudtrace.model.InvestigationCase;

/**
 * Database access for investigation cases. Spring Data generates the implementation.
 */
public interface InvestigationCaseRepository extends JpaRepository<InvestigationCase, Long> {
}
