package com.cloudtrace.risk;

/**
 * Risk band derived from a 0-100 risk score: 0-29 LOW, 30-54 MEDIUM, 55-79 HIGH, 80-100 CRITICAL.
 */
public enum RiskLevel {
    LOW, MEDIUM, HIGH, CRITICAL;

    public static RiskLevel fromScore(int score) {
        if (score >= 80) {
            return CRITICAL;
        }
        if (score >= 55) {
            return HIGH;
        }
        if (score >= 30) {
            return MEDIUM;
        }
        return LOW;
    }
}
