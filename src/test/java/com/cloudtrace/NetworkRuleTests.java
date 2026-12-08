package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import com.cloudtrace.detection.InboundSshFromInternetRule;
import com.cloudtrace.detection.LargeOutboundTransferRule;
import com.cloudtrace.detection.NetworkAddresses;
import com.cloudtrace.model.CloudEvent;

class NetworkRuleTests {

    private static CloudEvent flow(String src, String dst, int dport, int protocol, long bytes, String action) {
        String json = String.format("{\"interfaceId\":\"eni-1\",\"srcaddr\":\"%s\",\"dstaddr\":\"%s\",\"srcport\":50000,"
                + "\"dstport\":%d,\"protocol\":%d,\"packets\":10,\"bytes\":%d,\"action\":\"%s\"}",
                src, dst, dport, protocol, bytes, action);
        return new CloudEvent(1L, 1L, Instant.parse("2026-10-10T10:14:00Z"), "AWS", "VPC_FLOW_LOGS", "VPC", action,
                "eni-1", src, null, "eni-1 " + dst + ":" + dport, json, 1);
    }

    @Test
    void addressClassification() {
        assertThat(NetworkAddresses.isPrivate("10.0.1.25")).isTrue();
        assertThat(NetworkAddresses.isPrivate("172.31.255.1")).isTrue();
        assertThat(NetworkAddresses.isPrivate("172.32.0.1")).isFalse();
        assertThat(NetworkAddresses.isPrivate("192.168.0.9")).isTrue();
        assertThat(NetworkAddresses.isPublic("203.0.113.50")).isTrue();
        assertThat(NetworkAddresses.isPublic("10.0.1.25")).isFalse();
        assertThat(NetworkAddresses.isPublic("2001:db8::1")).isTrue();
        assertThat(NetworkAddresses.isPublic("fd00::1")).isFalse();
        assertThat(NetworkAddresses.isPublic("-")).isFalse();
        assertThat(NetworkAddresses.isPublic("example.com")).isFalse();
    }

    @Test
    void inboundSshRuleMatchesOnlyAcceptedInternetSsh() {
        InboundSshFromInternetRule rule = new InboundSshFromInternetRule();
        assertThat(rule.evaluate(flow("203.0.113.50", "10.0.1.25", 22, 6, 9800, "ACCEPT"))).isPresent();
        assertThat(rule.evaluate(flow("203.0.113.50", "10.0.1.25", 22, 6, 60, "REJECT"))).isEmpty();
        assertThat(rule.evaluate(flow("10.0.2.10", "10.0.1.25", 22, 6, 9800, "ACCEPT"))).isEmpty();
        assertThat(rule.evaluate(flow("203.0.113.50", "10.0.1.25", 443, 6, 9800, "ACCEPT"))).isEmpty();
        assertThat(rule.evaluate(flow("203.0.113.50", "10.0.1.25", 22, 17, 9800, "ACCEPT"))).isEmpty();
    }

    @Test
    void largeOutboundRuleUsesTheThreshold() {
        LargeOutboundTransferRule rule = new LargeOutboundTransferRule(50_000_000);
        assertThat(rule.evaluate(flow("10.0.1.25", "203.0.113.50", 443, 6, 268_435_456, "ACCEPT"))).isPresent();
        assertThat(rule.evaluate(flow("10.0.1.25", "203.0.113.50", 443, 6, 50_000_000, "ACCEPT"))).isPresent();
        assertThat(rule.evaluate(flow("10.0.1.25", "198.51.100.200", 443, 6, 8_388_608, "ACCEPT"))).isEmpty();
        assertThat(rule.evaluate(flow("10.0.1.25", "10.0.3.3", 443, 6, 268_435_456, "ACCEPT"))).isEmpty();
        assertThat(rule.evaluate(flow("10.0.1.25", "203.0.113.50", 443, 6, 268_435_456, "REJECT"))).isEmpty();
    }
}
