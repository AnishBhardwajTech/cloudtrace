package com.cloudtrace.detection;

import java.util.Optional;

import org.springframework.stereotype.Component;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Severity;
import com.cloudtrace.service.VpcFlowLogParserService;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * CT-N001 (Stage 11): a VPC flow record shows an inbound TCP connection to port 22 from a public
 * address to a private address, and it was ACCEPTed. A flow log proves the connection was allowed
 * through, not that an SSH login succeeded, so the reason says so.
 */
@Component
public class InboundSshFromInternetRule implements DetectionRule {

    public static final String RULE_ID = "CT-N001";

    @Override
    public String ruleId() {
        return RULE_ID;
    }

    @Override
    public Optional<RuleMatch> evaluate(CloudEvent event) {
        if (!VpcFlowLogParserService.SOURCE_TYPE.equals(event.getSourceType()) || !"ACCEPT".equals(event.getAction())) {
            return Optional.empty();
        }
        JsonNode p = EventParameters.of(event);
        String src = EventParameters.text(p, "srcaddr");
        String dst = EventParameters.text(p, "dstaddr");
        if (p.path("dstport").asInt(-1) != 22 || p.path("protocol").asInt(-1) != 6
                || !NetworkAddresses.isPublic(src) || !NetworkAddresses.isPrivate(dst)) {
            return Optional.empty();
        }
        String reason = String.format(
                "VPC flow record on %s: TCP connection from internet address %s to %s port 22 (SSH) was ACCEPTED "
                        + "at %s (%s packets, %s bytes). The flow log shows the connection was allowed; it cannot "
                        + "show whether a login succeeded.",
                EventParameters.text(p, "interfaceId"), src, dst, event.getTimestamp(),
                p.path("packets").asText(), p.path("bytes").asText());
        return Optional.of(new RuleMatch(
                "Inbound SSH from the internet accepted",
                "A connection from a public address to SSH (tcp/22) on a private host was allowed through.",
                Severity.HIGH,
                MitreCatalog.EXTERNAL_REMOTE_SERVICES.name(),
                MitreCatalog.EXTERNAL_REMOTE_SERVICES.id(),
                reason));
    }
}
