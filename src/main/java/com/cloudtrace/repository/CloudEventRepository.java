package com.cloudtrace.repository;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.cloudtrace.model.CloudEvent;

/**
 * Database access for normalized events.
 */
public interface CloudEventRepository extends JpaRepository<CloudEvent, Long> {

    /** Ingestion order (evidence by evidence, record by record). */
    List<CloudEvent> findByCaseIdOrderByIdAsc(Long caseId);

    /** Chronological order; ties broken by evidence and original record position. */
    List<CloudEvent> findByCaseIdOrderByTimestampAscEvidenceIdAscRawEventIndexAsc(Long caseId);

    long countByCaseId(Long caseId);
}
