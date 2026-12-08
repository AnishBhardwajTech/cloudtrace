package com.cloudtrace.detection;

import java.util.Optional;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Severity;
import com.cloudtrace.service.VpcFlowLogParserService;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * CT-N002 (Stage 11): an ACCEPTed VPC flow from a private address to a public address carried at
 * least cloudtrace.detection.outbound-bytes-threshold bytes (default 50,000,000) in one record.
 */
@Component
public class LargeOutboundTransferRule implements DetectionRule {

    public static final String RULE_ID = "CT-N002";

    private final long thresholdBytes;

    public LargeOutboundTransferRule(
            @Value("${cloudtrace.detection.outbound-bytes-threshold:50000000}") long thresholdBytes) {
        this.thresholdBytes = thresholdBytes;
    }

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
        long bytes = p.path("bytes").asLong(0);
        if (bytes < thresholdBytes || !NetworkAddresses.isPrivate(src) || !NetworkAddresses.isPublic(dst)) {
            return Optional.empty();
        }
        String reason = String.format(
                "VPC flow record on %s: %s sent %,d bytes (%.1f MiB) to internet address %s port %s at %s. "
                        + "The threshold is %,d bytes per flow record.",
                EventParameters.text(p, "interfaceId"), src, bytes, bytes / 1048576.0, dst,
                p.path("dstport").asText(), event.getTimestamp(), thresholdBytes);
        return Optional.of(new RuleMatch(
                "Large outbound transfer to the internet",
                "A private host sent an unusually large amount of data to a public address in one flow.",
                Severity.HIGH,
                MitreCatalog.EXFILTRATION_OVER_ALTERNATIVE_PROTOCOL.name(),
                MitreCatalog.EXFILTRATION_OVER_ALTERNATIVE_PROTOCOL.id(),
                reason));
    }
}
