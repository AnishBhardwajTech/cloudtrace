package com.cloudtrace.dto;

/**
 * Parsing outcome for one evidence file: how many records were in the Records array, how
 * many became normalized CloudEvents, and how many were skipped as malformed.
 */
public record ParseStatistics(int recordsReceived, int recordsParsed, int recordsFailed) {
}
