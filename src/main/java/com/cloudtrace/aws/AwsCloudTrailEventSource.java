package com.cloudtrace.aws;

import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.auth.credentials.ProfileCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudtrail.CloudTrailClient;
import software.amazon.awssdk.services.cloudtrail.CloudTrailClientBuilder;
import software.amazon.awssdk.services.cloudtrail.model.Event;
import software.amazon.awssdk.services.cloudtrail.model.LookupAttribute;
import software.amazon.awssdk.services.cloudtrail.model.LookupEventsRequest;
import software.amazon.awssdk.services.cloudtrail.model.LookupEventsResponse;

/**
 * Reads CloudTrail management events with the AWS SDK for Java v2 (CloudTrail LookupEvents).
 * Read-only: LookupEvents is the only API call made. Credentials come from the named profile in
 * cloudtrace.aws.profile, or the SDK's default chain (environment variables, ~/.aws/credentials,
 * ...). cloudtrace.aws.endpoint-override points the client at a test or LocalStack endpoint
 * instead of real AWS.
 */
@Component
public class AwsCloudTrailEventSource implements CloudTrailEventSource {

    /** LookupEvents returns at most 50 events per page. */
    static final int PAGE_SIZE = 50;

    private final String profile;
    private final String endpointOverride;

    public AwsCloudTrailEventSource(@Value("${cloudtrace.aws.profile:}") String profile,
                                    @Value("${cloudtrace.aws.endpoint-override:}") String endpointOverride) {
        this.profile = profile;
        this.endpointOverride = endpointOverride;
    }

    @Override
    public LookupResult lookup(String region, Instant startTime, Instant endTime, String attributeKey,
                               String attributeValue, int maxEvents) {
        try (CloudTrailClient client = client(region)) {
            List<String> raw = new ArrayList<>();
            String nextToken = null;
            int pages = 0;
            do {
                LookupEventsRequest.Builder request = LookupEventsRequest.builder()
                        .startTime(startTime)
                        .endTime(endTime)
                        .maxResults(Math.min(PAGE_SIZE, maxEvents - raw.size()))
                        .nextToken(nextToken);
                if (attributeKey != null) {
                    request.lookupAttributes(LookupAttribute.builder()
                            .attributeKey(attributeKey).attributeValue(attributeValue).build());
                }
                LookupEventsResponse response = client.lookupEvents(request.build());
                pages++;
                for (Event e : response.events()) {
                    if (raw.size() < maxEvents && e.cloudTrailEvent() != null) {
                        raw.add(e.cloudTrailEvent());
                    }
                }
                nextToken = response.nextToken();
            } while (nextToken != null && raw.size() < maxEvents);
            return new LookupResult(raw, pages, nextToken != null);
        }
    }

    private CloudTrailClient client(String region) {
        CloudTrailClientBuilder builder = CloudTrailClient.builder()
                .region(Region.of(region))
                .credentialsProvider(credentials());
        if (!endpointOverride.isBlank()) {
            builder.endpointOverride(URI.create(endpointOverride));
        }
        return builder.build();
    }

    private AwsCredentialsProvider credentials() {
        return profile.isBlank()
                ? DefaultCredentialsProvider.builder().build()
                : ProfileCredentialsProvider.create(profile);
    }

    public String credentialsSource() {
        return profile.isBlank() ? "SDK default chain (environment variables, then ~/.aws/credentials [default], ...)"
                : "AWS profile '" + profile + "' in ~/.aws/credentials";
    }

    public String endpointOverride() {
        return endpointOverride;
    }
}
