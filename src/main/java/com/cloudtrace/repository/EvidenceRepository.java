package com.cloudtrace.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.cloudtrace.model.Evidence;

/**
 * Database access for evidence metadata.
 */
public interface EvidenceRepository extends JpaRepository<Evidence, Long> {

    List<Evidence> findByCaseIdOrderByIdAsc(Long caseId);
}
