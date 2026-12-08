package com.cloudtrace.aws;

import java.time.Instant;
import java.util.List;

/**
 * Where live CloudTrail events come from (Stage 13). The real implementation calls the AWS API;
 * keeping it behind an interface lets the rest of the pipeline be tested without an AWS account.
 */
public interface CloudTrailEventSource {

    /**
     * @param attributeKey   optional LookupEvents attribute (for example Username), or null
     * @param attributeValue value for attributeKey, or null
     * @return the raw CloudTrail records exactly as AWS returned them, newest first, at most maxEvents
     */
    LookupResult lookup(String region, Instant startTime, Instant endTime, String attributeKey, String attributeValue,
                        int maxEvents);

    /** Raw CloudTrail records (each one JSON object as a string) and how many API pages were read. */
    record LookupResult(List<String> rawEvents, int pages, boolean truncated) {
    }
}
