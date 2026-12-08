package com.cloudtrace.detection;

import java.util.List;

/**
 * One MITRE ATT&CK (Enterprise) technique as checked on attack.mitre.org. previousId is the ID
 * the same behaviour had in ATT&CK versions before v19, where it changed; null otherwise.
 */
public record MitreTechnique(
        String id,
        String name,
        List<String> tactics,
        String url,
        String previousId) {
}
