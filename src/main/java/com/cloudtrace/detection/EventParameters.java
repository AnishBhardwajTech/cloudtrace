package com.cloudtrace.detection;

import com.cloudtrace.model.CloudEvent;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.MissingNode;

/**
 * Small helpers for reading a CloudEvent's requestParameters JSON safely inside rules.
 */
public final class EventParameters {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private EventParameters() {
    }

    /** Parsed requestParameters, or a MissingNode when absent or not valid JSON. */
    public static JsonNode of(CloudEvent event) {
        String json = event.getRequestParameters();
        if (json == null || json.isBlank()) {
            return MissingNode.getInstance();
        }
        try {
            return MAPPER.readTree(json);
        } catch (JsonProcessingException ex) {
            return MissingNode.getInstance();
        }
    }

    /** Text value of a field, or null. */
    public static String text(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.isValueNode() && !value.asText().isBlank() ? value.asText() : null;
    }

    /** Value or a readable placeholder for use in reason text. */
    public static String orUnknown(String value) {
        return value == null ? "unknown" : value;
    }
}
