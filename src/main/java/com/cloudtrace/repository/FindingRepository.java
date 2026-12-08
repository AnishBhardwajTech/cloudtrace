package com.cloudtrace.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import com.cloudtrace.model.Finding;

/**
 * Database access for findings.
 */
public interface FindingRepository extends JpaRepository<Finding, Long> {

    List<Finding> findByCaseIdOrderByIdAsc(Long caseId);

    long countByCaseId(Long caseId);

    /** Bulk delete used by idempotent re-analysis. Events and evidence are never touched. */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("delete from Finding f where f.caseId = :caseId")
    int deleteByCaseId(@Param("caseId") Long caseId);
}
