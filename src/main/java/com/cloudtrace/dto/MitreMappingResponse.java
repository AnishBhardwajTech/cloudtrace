package com.cloudtrace.dto;

import java.util.List;

import com.cloudtrace.detection.MitreTechnique;

/**
 * GET /api/mitre/mapping: which ATT&CK technique each CloudTrace rule maps to, and when the
 * mapping was checked on attack.mitre.org.
 */
public record MitreMappingResponse(
        String attackVersion,
        String checkedOn,
        List<RuleMapping> rules,
        String note) {

    public record RuleMapping(String ruleId, MitreTechnique technique) {
    }
}
