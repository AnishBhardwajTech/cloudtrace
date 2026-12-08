package com.cloudtrace.service;

import java.util.List;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.cloudtrace.dto.CloudEventResponse;
import com.cloudtrace.repository.CloudEventRepository;

/**
 * Read-side queries over normalized events: the raw event list and the chronological timeline.
 */
@Service
public class TimelineService {

    private final CaseService caseService;
    private final CloudEventRepository eventRepository;

    public TimelineService(CaseService caseService, CloudEventRepository eventRepository) {
        this.caseService = caseService;
        this.eventRepository = eventRepository;
    }

    @Transactional(readOnly = true)
    public List<CloudEventResponse> events(Long caseId) {
        caseService.getCase(caseId);
        return eventRepository.findByCaseIdOrderByIdAsc(caseId).stream().map(CloudEventResponse::from).toList();
    }

    @Transactional(readOnly = true)
    public List<CloudEventResponse> timeline(Long caseId) {
        caseService.getCase(caseId);
        return eventRepository.findByCaseIdOrderByTimestampAscEvidenceIdAscRawEventIndexAsc(caseId).stream()
                .map(CloudEventResponse::from)
                .toList();
    }
}
