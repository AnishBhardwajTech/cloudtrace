package com.cloudtrace.aws;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import com.cloudtrace.dto.AwsAcquisitionRequest;
import com.cloudtrace.dto.AwsStatusResponse;
import com.cloudtrace.dto.EvidenceResponse;
import com.cloudtrace.service.CaseService;
import com.cloudtrace.service.EvidenceService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.regions.Region;

/**
 * Live CloudTrail acquisition (Stage 13): validates the request, pulls events through
 * CloudTrailEventSource, writes them as a CloudTrail-format file {"Records":[...]} with every
 * record kept byte-for-byte as AWS returned it, then hands the file to the normal evidence
 * pipeline (store, SHA-256, parse). Disabled unless cloudtrace.aws.acquisition.enabled=true.
 * The AWS call happens outside any database transaction.
 */
@Service
public class AwsAcquisitionService {

    private static final Logger log = LoggerFactory.getLogger(AwsAcquisitionService.class);

    /** CloudTrail event history (LookupEvents) covers the last 90 days. */
    static final Duration MAX_RANGE = Duration.ofDays(90);

    static final Set<String> ATTRIBUTE_KEYS = Set.of("EventId", "EventName", "ReadOnly", "Username",
            "ResourceType", "ResourceName", "EventSource", "AccessKeyId");

    private static final DateTimeFormatter FILE_TIME = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'")
            .withZone(ZoneOffset.UTC);

    private final boolean enabled;
    private final String defaultRegion;
    private final int maxEventsLimit;
    private final CloudTrailEventSource eventSource;
    private final AwsCloudTrailEventSource awsSource;
    private final CaseService caseService;
    private final EvidenceService evidenceService;
    private final ObjectMapper objectMapper;

    public AwsAcquisitionService(@Value("${cloudtrace.aws.acquisition.enabled:false}") boolean enabled,
                                 @Value("${cloudtrace.aws.region:us-east-1}") String defaultRegion,
                                 @Value("${cloudtrace.aws.max-events:5000}") int maxEventsLimit,
                                 CloudTrailEventSource eventSource, AwsCloudTrailEventSource awsSource,
                                 CaseService caseService, EvidenceService evidenceService, ObjectMapper objectMapper) {
        this.enabled = enabled;
        this.defaultRegion = defaultRegion;
        this.maxEventsLimit = maxEventsLimit;
        this.eventSource = eventSource;
        this.awsSource = awsSource;
        this.caseService = caseService;
        this.evidenceService = evidenceService;
        this.objectMapper = objectMapper;
    }

    public EvidenceResponse acquire(Long caseId, AwsAcquisitionRequest request) {
        caseService.getCase(caseId); // 404 first, even when disabled
        if (!enabled) {
            throw new AwsAcquisitionException(HttpStatus.SERVICE_UNAVAILABLE,
                    "Live AWS acquisition is disabled. Set cloudtrace.aws.acquisition.enabled=true and configure "
                            + "AWS credentials (see STAGE-13.md). Uploading CloudTrail files still works.");
        }
        String region = blank(request.region()) ? defaultRegion : request.region().trim();
        int maxEvents = request.maxEvents() == null ? maxEventsLimit : request.maxEvents();
        validate(request, region, maxEvents);
        String key = blank(request.lookupAttributeKey()) ? null : request.lookupAttributeKey().trim();
        String value = key == null ? null : request.lookupAttributeValue().trim();

        CloudTrailEventSource.LookupResult result;
        try {
            result = eventSource.lookup(region, request.startTime(), request.endTime(), key, value, maxEvents);
        } catch (AwsServiceException ex) {
            log.warn("AWS rejected LookupEvents: {}", ex.getMessage());
            throw new AwsAcquisitionException(HttpStatus.BAD_GATEWAY, "AWS rejected the request: "
                    + ex.awsErrorDetails().errorCode() + ": " + ex.awsErrorDetails().errorMessage());
        } catch (SdkClientException ex) {
            log.warn("Could not call AWS: {}", ex.getMessage());
            throw new AwsAcquisitionException(HttpStatus.BAD_GATEWAY,
                    "Could not reach AWS or load credentials: " + ex.getMessage());
        }

        List<String> kept = new ArrayList<>();
        int skipped = 0;
        for (String raw : result.rawEvents()) {
            if (isJsonObject(raw)) {
                kept.add(raw);
            } else {
                skipped++;
            }
        }
        // Each record is copied verbatim; only the {"Records":[ ... ]} wrapper is added.
        String file = "{\"Records\":[\n" + String.join(",\n", kept) + "\n]}\n";

        String fileName = String.format("cloudtrail-lookupevents-%s-%s-%s.json", region,
                FILE_TIME.format(request.startTime()), FILE_TIME.format(request.endTime()));
        String detail = String.format("AWS CloudTrail LookupEvents; region %s; %s to %s; filter %s; %d event(s) in %d "
                        + "page(s)%s%s; retrieved %s%s",
                region, request.startTime(), request.endTime(), key == null ? "none" : key + "=" + value, kept.size(),
                result.pages(), result.truncated() ? "; stopped at maxEvents " + maxEvents : "",
                skipped > 0 ? "; " + skipped + " unreadable record(s) skipped" : "", Instant.now(),
                awsSource.endpointOverride().isBlank() ? ""
                        : "; endpoint override " + awsSource.endpointOverride() + " (not real AWS)");
        if (detail.length() > 500) {
            detail = detail.substring(0, 500);
        }
        return evidenceService.acquireFromAws(caseId, fileName, file.getBytes(StandardCharsets.UTF_8), detail);
    }

    private void validate(AwsAcquisitionRequest r, String region, int maxEvents) {
        if (r.startTime() == null || r.endTime() == null) {
            throw bad("startTime and endTime are required (ISO-8601 UTC, e.g. 2026-10-10T09:00:00Z).");
        }
        if (!r.startTime().isBefore(r.endTime())) {
            throw bad("startTime must be before endTime.");
        }
        if (Duration.between(r.startTime(), r.endTime()).compareTo(MAX_RANGE) > 0) {
            throw bad("The time range may be at most 90 days (CloudTrail event history limit).");
        }
        if (maxEvents < 1 || maxEvents > maxEventsLimit) {
            throw bad("maxEvents must be between 1 and " + maxEventsLimit + ".");
        }
        if (!Region.regions().contains(Region.of(region))) {
            throw bad("Unknown AWS region '" + region + "'.");
        }
        boolean hasKey = !blank(r.lookupAttributeKey());
        if (hasKey && !ATTRIBUTE_KEYS.contains(r.lookupAttributeKey().trim())) {
            throw bad("lookupAttributeKey must be one of " + ATTRIBUTE_KEYS.stream().sorted().toList() + ".");
        }
        if (hasKey == blank(r.lookupAttributeValue())) {
            throw bad("lookupAttributeKey and lookupAttributeValue must be given together.");
        }
    }

    public AwsStatusResponse status() {
        String endpoint = awsSource.endpointOverride().isBlank() ? "AWS public endpoint for the region"
                : awsSource.endpointOverride() + " (override: not real AWS)";
        return new AwsStatusResponse(enabled, defaultRegion, awsSource.credentialsSource(), endpoint, maxEventsLimit,
                List.of("cloudtrail:LookupEvents"),
                enabled ? "Live acquisition is enabled. No AWS call is made by this status check."
                        : "Live acquisition is disabled (default). File upload works as before.");
    }

    private boolean isJsonObject(String raw) {
        try {
            JsonNode node = objectMapper.readTree(raw);
            return node != null && node.isObject();
        } catch (Exception ex) {
            return false;
        }
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }

    private static AwsAcquisitionException bad(String message) {
        return new AwsAcquisitionException(HttpStatus.BAD_REQUEST, message);
    }
}
