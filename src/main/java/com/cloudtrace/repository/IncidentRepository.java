package com.cloudtrace.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import com.cloudtrace.model.Incident;

/**
 * Database access for incidents.
 */
public interface IncidentRepository extends JpaRepository<Incident, Long> {

    List<Incident> findByCaseIdOrderByIdAsc(Long caseId);

    long countByCaseId(Long caseId);

    /** Bulk delete used by idempotent re-analysis. */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("delete from Incident i where i.caseId = :caseId")
    int deleteByCaseId(@Param("caseId") Long caseId);
}
