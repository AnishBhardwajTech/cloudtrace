package com.cloudtrace.controller;

import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.cloudtrace.dto.CloudEventResponse;
import com.cloudtrace.service.TimelineService;

/**
 * Endpoints for normalized events and the chronological timeline of a case.
 */
@RestController
@RequestMapping("/api/cases/{caseId}")
public class EventController {

    private final TimelineService timelineService;

    public EventController(TimelineService timelineService) {
        this.timelineService = timelineService;
    }

    @GetMapping("/events")
    public List<CloudEventResponse> events(@PathVariable Long caseId) {
        return timelineService.events(caseId);
    }

    @GetMapping("/timeline")
    public List<CloudEventResponse> timeline(@PathVariable Long caseId) {
        return timelineService.timeline(caseId);
    }
}
