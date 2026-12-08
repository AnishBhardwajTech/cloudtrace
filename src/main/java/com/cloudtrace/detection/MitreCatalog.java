package com.cloudtrace.detection;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The verified MITRE ATT&CK mapping for every CloudTrace detection rule (Stage 10). Each entry
 * was checked by hand on attack.mitre.org; ATTACK_VERSION and CHECKED_ON record when. ATT&CK v19
 * replaced the Defense Evasion tactic with Stealth and Defense Impairment and moved the
 * "impair defenses" sub-techniques, so CT-R003 and CT-R005 have new IDs (old ones in previousId).
 */
public final class MitreCatalog {

    public static final String ATTACK_VERSION = "ATT&CK Enterprise v20";
    public static final String CHECKED_ON = "2026-10-25";

    /** ATT&CK Enterprise tactics in matrix order (v20), used to sort tactic lists. */
    public static final List<String> TACTIC_ORDER = List.of(
            "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
            "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery",
            "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact");

    public static final MitreTechnique ADDITIONAL_CLOUD_CREDENTIALS = new MitreTechnique(
            "T1098.001", "Account Manipulation: Additional Cloud Credentials",
            List.of("Persistence", "Privilege Escalation"),
            "https://attack.mitre.org/techniques/T1098/001/", null);

    public static final MitreTechnique ADDITIONAL_CLOUD_ROLES = new MitreTechnique(
            "T1098.003", "Account Manipulation: Additional Cloud Roles",
            List.of("Persistence", "Privilege Escalation"),
            "https://attack.mitre.org/techniques/T1098/003/", null);

    public static final MitreTechnique CLOUD_FIREWALL = new MitreTechnique(
            "T1686.001", "Disable or Modify System Firewall: Cloud Firewall",
            List.of("Defense Impairment"),
            "https://attack.mitre.org/techniques/T1686/001/", "T1562.007");

    public static final MitreTechnique DATA_FROM_CLOUD_STORAGE = new MitreTechnique(
            "T1530", "Data from Cloud Storage",
            List.of("Collection"),
            "https://attack.mitre.org/techniques/T1530/", null);

    public static final MitreTechnique DISABLE_OR_MODIFY_CLOUD_LOG = new MitreTechnique(
            "T1685.002", "Disable or Modify Tools: Disable or Modify Cloud Log",
            List.of("Defense Impairment"),
            "https://attack.mitre.org/techniques/T1685/002/", "T1562.008");

    /** Stage 11 (CT-N001). ATT&CK lists external-facing SSH as a procedure example. */
    public static final MitreTechnique EXTERNAL_REMOTE_SERVICES = new MitreTechnique(
            "T1133", "External Remote Services",
            List.of("Initial Access", "Persistence"),
            "https://attack.mitre.org/techniques/T1133/", null);

    /** Stage 11 (CT-N002). Flow logs cannot show the protocol in use, so no sub-technique is claimed. */
    public static final MitreTechnique EXFILTRATION_OVER_ALTERNATIVE_PROTOCOL = new MitreTechnique(
            "T1048", "Exfiltration Over Alternative Protocol",
            List.of("Exfiltration"),
            "https://attack.mitre.org/techniques/T1048/", null);

    private static final Map<String, MitreTechnique> BY_RULE = new LinkedHashMap<>();
    private static final Map<String, MitreTechnique> BY_ID = new LinkedHashMap<>();

    static {
        BY_RULE.put(CreateAccessKeyRule.RULE_ID, ADDITIONAL_CLOUD_CREDENTIALS);
        BY_RULE.put(AdminPolicyAttachmentRule.RULE_ID, ADDITIONAL_CLOUD_ROLES);
        BY_RULE.put(PublicSshExposureRule.RULE_ID, CLOUD_FIREWALL);
        BY_RULE.put(SensitiveS3AccessRule.RULE_ID, DATA_FROM_CLOUD_STORAGE);
        BY_RULE.put(CloudTrailDisruptionRule.RULE_ID, DISABLE_OR_MODIFY_CLOUD_LOG);
        BY_RULE.put(InboundSshFromInternetRule.RULE_ID, EXTERNAL_REMOTE_SERVICES);
        BY_RULE.put(LargeOutboundTransferRule.RULE_ID, EXFILTRATION_OVER_ALTERNATIVE_PROTOCOL);
        BY_RULE.values().forEach(t -> BY_ID.put(t.id(), t));
    }

    private MitreCatalog() {
    }

    /** Technique for a rule id, or null if the rule has no mapping. */
    public static MitreTechnique forRule(String ruleId) {
        return BY_RULE.get(ruleId);
    }

    /** Technique for a technique id such as T1530, or null if it is not in the catalog. */
    public static MitreTechnique byId(String techniqueId) {
        return techniqueId == null ? null : BY_ID.get(techniqueId);
    }

    public static Map<String, MitreTechnique> byRule() {
        return Map.copyOf(BY_RULE);
    }

    /** Sorts tactic names into ATT&CK matrix order; unknown names go last. */
    public static List<String> sortTactics(Collection<String> tactics) {
        return tactics.stream().distinct()
                .sorted((a, b) -> Integer.compare(rank(a), rank(b)))
                .toList();
    }

    private static int rank(String tactic) {
        int i = TACTIC_ORDER.indexOf(tactic);
        return i < 0 ? Integer.MAX_VALUE : i;
    }
}
