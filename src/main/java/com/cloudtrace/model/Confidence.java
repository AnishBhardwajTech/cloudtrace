package com.cloudtrace.model;

/**
 * Heuristic confidence of a correlated incident. A label defined by the correlation rule,
 * not a statistically calibrated probability.
 */
public enum Confidence {
    LOW,
    MEDIUM,
    HIGH
}
