package com.cloudtrace.detection;

import com.cloudtrace.model.Severity;

/**
 * What a detection rule returns when it fires. The rule engine turns this into a stored
 * Finding with the event and evidence references, so rules never deal with persistence.
 */
public record RuleMatch(
        String title,
        String description,
        Severity severity,
        String mitreTechnique,
        String mitreTechniqueId,
        String reason) {

    /**
     * Marker for MITRE mappings not checked on attack.mitre.org. Since Stage 10 every CloudTrace rule
     * uses a verified MitreCatalog entry; the marker remains for findings stored by earlier stages.
     */
    public static final String TO_VERIFY = "TO_VERIFY";
}
