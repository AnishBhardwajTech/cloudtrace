package com.cloudtrace.service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import com.cloudtrace.dto.ParseStatistics;
import com.cloudtrace.exception.InvalidEvidenceException;
import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Evidence;
import com.cloudtrace.repository.CloudEventRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Reads a PRESERVED CloudTrail-compatible file and converts each record in its Records array
 * into a normalized CloudEvent. This is the only class that knows CloudTrail field names.
 * It does not detect attacks or create findings.
 */
@Service
public class CloudTrailParserService {

    private static final Logger log = LoggerFactory.getLogger(CloudTrailParserService.class);

    static final String PROVIDER = "AWS";
    static final String SOURCE_TYPE = "CLOUDTRAIL";

    private static final Map<String, String> SERVICE_NAMES = Map.of(
            "iam.amazonaws.com", "IAM",
            "ec2.amazonaws.com", "EC2",
            "s3.amazonaws.com", "S3",
            "cloudtrail.amazonaws.com", "CloudTrail",
            "sts.amazonaws.com", "STS",
            "signin.amazonaws.com", "SignIn",
            "kms.amazonaws.com", "KMS",
            "lambda.amazonaws.com", "Lambda");

    private final EvidenceStorageService storageService;
    private final CloudEventRepository eventRepository;
    private final ObjectMapper objectMapper;

    public CloudTrailParserService(EvidenceStorageService storageService, CloudEventRepository eventRepository,
                                   ObjectMapper objectMapper) {
        this.storageService = storageService;
        this.eventRepository = eventRepository;
        this.objectMapper = objectMapper;
    }

    public ParseStatistics parse(Evidence evidence) {
        JsonNode records = readRecords(evidence);

        List<CloudEvent> events = new ArrayList<>();
        int failed = 0;
        for (int index = 0; index < records.size(); index++) {
            CloudEvent event = toEvent(records.get(index), index, evidence);
            if (event == null) {
                failed++;
            } else {
                events.add(event);
            }
        }
        eventRepository.saveAll(events);
        return new ParseStatistics(records.size(), events.size(), failed);
    }

    private JsonNode readRecords(Evidence evidence) {
        JsonNode root;
        try (InputStream in = Files.newInputStream(storageService.resolve(evidence.getRawFilePath()))) {
            root = objectMapper.readTree(in);
        } catch (IOException ex) {
            throw new InvalidEvidenceException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Evidence file is not valid JSON.");
        }
        JsonNode records = root == null ? null : root.get("Records");
        if (records == null || !records.isArray()) {
            throw new InvalidEvidenceException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Evidence file is not CloudTrail-compatible: expected a top-level \"Records\" array.");
        }
        return records;
    }

    /** Returns null when the record lacks the minimum fields (eventTime, eventName). */
    private CloudEvent toEvent(JsonNode record, int index, Evidence evidence) {
        if (record == null || !record.isObject()) {
            log.debug("Record {} of evidence {} is not a JSON object", index, evidence.getId());
            return null;
        }
        String eventName = text(record, "eventName");
        Instant timestamp = parseTime(text(record, "eventTime"));
        if (eventName == null || timestamp == null) {
            log.debug("Record {} of evidence {} lacks eventName or a valid eventTime", index, evidence.getId());
            return null;
        }
        JsonNode params = record.get("requestParameters");
        boolean hasParams = params != null && !params.isNull();

        return new CloudEvent(
                evidence.getCaseId(),
                evidence.getId(),
                timestamp,
                PROVIDER,
                SOURCE_TYPE,
                normalizeService(text(record, "eventSource")),
                eventName,
                principal(record.get("userIdentity")),
                text(record, "sourceIPAddress"),
                text(record, "awsRegion"),
                resource(record, hasParams ? params : null),
                hasParams ? params.toString() : null,
                index);
    }

    static String normalizeService(String eventSource) {
        if (eventSource == null) {
            return null;
        }
        String known = SERVICE_NAMES.get(eventSource.toLowerCase(Locale.ROOT));
        if (known != null) {
            return known;
        }
        int dot = eventSource.indexOf('.');
        return (dot > 0 ? eventSource.substring(0, dot) : eventSource).toUpperCase(Locale.ROOT);
    }

    /** userName, else last segment of arn, else principalId, else UNKNOWN. */
    static String principal(JsonNode identity) {
        if (identity == null || !identity.isObject()) {
            return "UNKNOWN";
        }
        String userName = text(identity, "userName");
        if (userName != null) {
            return userName;
        }
        String arn = text(identity, "arn");
        if (arn != null) {
            int slash = arn.lastIndexOf('/');
            return slash >= 0 ? arn.substring(slash + 1) : arn;
        }
        String principalId = text(identity, "principalId");
        return principalId != null ? principalId : "UNKNOWN";
    }

    /** First resources[].ARN, else a best-effort identifier from requestParameters. */
    static String resource(JsonNode record, JsonNode params) {
        JsonNode resources = record.get("resources");
        if (resources != null && resources.isArray() && !resources.isEmpty()) {
            String arn = text(resources.get(0), "ARN");
            if (arn != null) {
                return arn;
            }
        }
        if (params == null || !params.isObject()) {
            return null;
        }
        String bucket = text(params, "bucketName");
        if (bucket != null) {
            String key = text(params, "key");
            return key != null ? bucket + "/" + key : bucket;
        }
        for (String field : new String[] {"groupId", "name", "userName", "roleName"}) {
            String value = text(params, field);
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private static Instant parseTime(String value) {
        if (value == null) {
            return null;
        }
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException ex) {
            return null;
        }
    }

    private static String text(JsonNode node, String field) {
        if (node == null) {
            return null;
        }
        JsonNode value = node.get(field);
        if (value == null || value.isNull() || value.isContainerNode()) {
            return null;
        }
        String s = value.asText();
        return s.isBlank() ? null : s;
    }
}
