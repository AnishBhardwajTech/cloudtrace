package com.cloudtrace.service;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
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
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Reads a PRESERVED VPC Flow Log file in the AWS default (version 2) format and converts each
 * record into a normalized CloudEvent (Stage 11). This is the only class that knows flow log
 * field names. One record per line, 14 space-separated fields:
 *
 *   version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status
 *
 * A header line (starting with "version") and blank lines are skipped. Records with the wrong
 * field count, "-" placeholders (NODATA/SKIPDATA) or unreadable numbers are counted as failed.
 * rawEventIndex is the 0-based line number in the file, so line rawEventIndex + 1 in an editor.
 */
@Service
public class VpcFlowLogParserService {

    private static final Logger log = LoggerFactory.getLogger(VpcFlowLogParserService.class);

    static final String PROVIDER = "AWS";
    public static final String SOURCE_TYPE = "VPC_FLOW_LOGS";
    static final String SERVICE = "VPC";

    static final String[] FIELDS = {"version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport",
            "dstport", "protocol", "packets", "bytes", "start", "end", "action", "log-status"};

    private final EvidenceStorageService storageService;
    private final CloudEventRepository eventRepository;
    private final ObjectMapper objectMapper;

    public VpcFlowLogParserService(EvidenceStorageService storageService, CloudEventRepository eventRepository,
                                   ObjectMapper objectMapper) {
        this.storageService = storageService;
        this.eventRepository = eventRepository;
        this.objectMapper = objectMapper;
    }

    public ParseStatistics parse(Evidence evidence) {
        List<CloudEvent> events = new ArrayList<>();
        int received = 0;
        int failed = 0;
        boolean sawHeader = false;
        try (BufferedReader reader = Files.newBufferedReader(
                storageService.resolve(evidence.getRawFilePath()), StandardCharsets.UTF_8)) {
            String line;
            int lineIndex = -1;
            while ((line = reader.readLine()) != null) {
                lineIndex++;
                String trimmed = line.strip();
                if (trimmed.isEmpty()) {
                    continue;
                }
                if (trimmed.startsWith("version ")) {
                    sawHeader = true;
                    continue;
                }
                received++;
                CloudEvent event = toEvent(trimmed.split("\\s+"), lineIndex, evidence);
                if (event == null) {
                    failed++;
                } else {
                    events.add(event);
                }
            }
        } catch (IOException ex) {
            throw new InvalidEvidenceException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Evidence file could not be read as UTF-8 text.");
        }
        if (events.isEmpty() && !sawHeader) {
            throw new InvalidEvidenceException(HttpStatus.UNPROCESSABLE_ENTITY,
                    "Evidence file is not a VPC Flow Log in the default format: no header and no valid records.");
        }
        eventRepository.saveAll(events);
        return new ParseStatistics(received, events.size(), failed);
    }

    /** Returns null when the line is not a usable default-format record. */
    private CloudEvent toEvent(String[] parts, int lineIndex, Evidence evidence) {
        if (parts.length != FIELDS.length) {
            log.debug("Line {} of evidence {} has {} fields, expected {}", lineIndex, evidence.getId(),
                    parts.length, FIELDS.length);
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        try {
            fields.put("version", Integer.parseInt(parts[0]));
            fields.put("accountId", parts[1]);
            fields.put("interfaceId", parts[2]);
            fields.put("srcaddr", requireAddress(parts[3]));
            fields.put("dstaddr", requireAddress(parts[4]));
            fields.put("srcport", Integer.parseInt(parts[5]));
            fields.put("dstport", Integer.parseInt(parts[6]));
            fields.put("protocol", Integer.parseInt(parts[7]));
            fields.put("packets", Long.parseLong(parts[8]));
            fields.put("bytes", Long.parseLong(parts[9]));
            fields.put("start", Long.parseLong(parts[10]));
            fields.put("end", Long.parseLong(parts[11]));
        } catch (IllegalArgumentException ex) {
            log.debug("Line {} of evidence {} has an unreadable field", lineIndex, evidence.getId());
            return null;
        }
        String action = parts[12];
        if (!"ACCEPT".equals(action) && !"REJECT".equals(action)) {
            return null;
        }
        fields.put("action", action);
        fields.put("logStatus", parts[13]);

        String json;
        try {
            json = objectMapper.writeValueAsString(fields);
        } catch (JsonProcessingException ex) {
            return null;
        }
        String resource = parts[2] + " " + parts[4] + ":" + parts[6];
        return new CloudEvent(
                evidence.getCaseId(),
                evidence.getId(),
                Instant.ofEpochSecond((Long) fields.get("start")),
                PROVIDER,
                SOURCE_TYPE,
                SERVICE,
                action,
                parts[2],          // no identity in flow logs: the network interface stands in as principal
                parts[3],
                null,              // the default format has no region field
                resource,
                json,
                lineIndex);
    }

    private static String requireAddress(String value) {
        if ("-".equals(value) || !value.matches("[0-9A-Fa-f:.]+")) {
            throw new IllegalArgumentException("not an IP address: " + value);
        }
        return value;
    }
}
