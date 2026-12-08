package com.cloudtrace.detection;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.springframework.stereotype.Component;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Severity;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * CT-R003: a security group rule allows SSH (tcp/22) from 0.0.0.0/0.
 * Accepts ipPermissions either as {"items":[...]} or as a plain array, because the exact
 * CloudTrail layout is still TO_VERIFY against real AWS records. MITRE: T1686.001 Cloud
 * Firewall (ATT&CK v20 describes adversaries creating new ingress rules in security groups).
 */
@Component
public class PublicSshExposureRule implements DetectionRule {

    public static final String RULE_ID = "CT-R003";
    private static final int SSH_PORT = 22;
    private static final String ANY_IPV4 = "0.0.0.0/0";

    @Override
    public String ruleId() {
        return RULE_ID;
    }

    @Override
    public Optional<RuleMatch> evaluate(CloudEvent event) {
        if (!"AuthorizeSecurityGroupIngress".equals(event.getAction())) {
            return Optional.empty();
        }
        JsonNode params = EventParameters.of(event);
        for (JsonNode permission : items(params.path("ipPermissions"))) {
            if (!coversSsh(permission)) {
                continue;
            }
            for (JsonNode range : items(permission.path("ipRanges"))) {
                if (ANY_IPV4.equals(EventParameters.text(range, "cidrIp"))) {
                    String reason = String.format(
                            "%s authorized inbound %s ports %s-%s from %s on security group %s from %s at %s. "
                                    + "SSH (port 22) is reachable from the entire internet.",
                            event.getPrincipal(), EventParameters.orUnknown(EventParameters.text(permission, "ipProtocol")),
                            EventParameters.orUnknown(EventParameters.text(permission, "fromPort")),
                            EventParameters.orUnknown(EventParameters.text(permission, "toPort")), ANY_IPV4,
                            EventParameters.orUnknown(EventParameters.text(params, "groupId")),
                            EventParameters.orUnknown(event.getSourceIp()), event.getTimestamp());
                    return Optional.of(new RuleMatch(
                            "SSH exposed to the internet",
                            "A security group ingress rule opened SSH (tcp/22) to 0.0.0.0/0.",
                            Severity.HIGH,
                            MitreCatalog.CLOUD_FIREWALL.name(),
                            MitreCatalog.CLOUD_FIREWALL.id(),
                            reason));
                }
            }
        }
        return Optional.empty();
    }

    /** True if the permission is "all traffic" or a tcp range that includes port 22. */
    private static boolean coversSsh(JsonNode permission) {
        String protocol = EventParameters.text(permission, "ipProtocol");
        if ("-1".equals(protocol)) {
            return true;
        }
        if (protocol != null && !"tcp".equalsIgnoreCase(protocol) && !"6".equals(protocol)) {
            return false;
        }
        JsonNode from = permission.path("fromPort");
        JsonNode to = permission.path("toPort");
        if (!from.canConvertToInt() || !to.canConvertToInt()) {
            return false;
        }
        return from.asInt() <= SSH_PORT && SSH_PORT <= to.asInt();
    }

    /** Elements of {"items":[...]} or of a plain array; empty otherwise. */
    private static List<JsonNode> items(JsonNode node) {
        JsonNode array = node.isArray() ? node : node.path("items");
        List<JsonNode> result = new ArrayList<>();
        if (array.isArray()) {
            array.forEach(result::add);
        }
        return result;
    }
}
