package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import com.cloudtrace.detection.PublicSshExposureRule;
import com.cloudtrace.model.CloudEvent;

class PublicSshExposureRuleTests {

    private final PublicSshExposureRule rule = new PublicSshExposureRule();

    private static CloudEvent ingress(String params) {
        return new CloudEvent(1L, 1L, Instant.parse("2026-10-10T10:12:00Z"), "AWS", "CLOUDTRAIL", "EC2",
                "AuthorizeSecurityGroupIngress", "victim-user", "203.0.113.50", "us-east-1", "sg-1", params, 0);
    }

    @Test
    void matchesItemsLayoutWithPort22() {
        String p = "{\"groupId\":\"sg-1\",\"ipPermissions\":{\"items\":[{\"ipProtocol\":\"tcp\",\"fromPort\":22,"
                + "\"toPort\":22,\"ipRanges\":{\"items\":[{\"cidrIp\":\"0.0.0.0/0\"}]}}]}}";
        assertThat(rule.evaluate(ingress(p))).isPresent();
    }

    @Test
    void matchesPlainArrayLayoutAndPortRange() {
        String p = "{\"ipPermissions\":[{\"ipProtocol\":\"tcp\",\"fromPort\":0,\"toPort\":1024,"
                + "\"ipRanges\":[{\"cidrIp\":\"0.0.0.0/0\"}]}]}";
        assertThat(rule.evaluate(ingress(p))).isPresent();
    }

    @Test
    void matchesAllTrafficProtocol() {
        String p = "{\"ipPermissions\":{\"items\":[{\"ipProtocol\":\"-1\","
                + "\"ipRanges\":{\"items\":[{\"cidrIp\":\"0.0.0.0/0\"}]}}]}}";
        assertThat(rule.evaluate(ingress(p))).isPresent();
    }

    @Test
    void ignoresOtherPortsAndPrivateRanges() {
        String https = "{\"ipPermissions\":{\"items\":[{\"ipProtocol\":\"tcp\",\"fromPort\":443,\"toPort\":443,"
                + "\"ipRanges\":{\"items\":[{\"cidrIp\":\"0.0.0.0/0\"}]}}]}}";
        String privateSsh = "{\"ipPermissions\":{\"items\":[{\"ipProtocol\":\"tcp\",\"fromPort\":22,\"toPort\":22,"
                + "\"ipRanges\":{\"items\":[{\"cidrIp\":\"10.0.0.0/8\"}]}}]}}";
        assertThat(rule.evaluate(ingress(https))).isEmpty();
        assertThat(rule.evaluate(ingress(privateSsh))).isEmpty();
        assertThat(rule.evaluate(ingress(null))).isEmpty();
    }
}
