package com.cloudtrace.detection;

import java.util.Optional;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.cloudtrace.model.CloudEvent;
import com.cloudtrace.model.Severity;
import com.fasterxml.jackson.databind.JsonNode;

/**
 * CT-R004: GetObject on the bucket designated as sensitive for this investigation
 * (cloudtrace.detection.sensitive-bucket). Reads from other buckets do not match.
 */
@Component
public class SensitiveS3AccessRule implements DetectionRule {

    public static final String RULE_ID = "CT-R004";

    private final String sensitiveBucket;

    public SensitiveS3AccessRule(@Value("${cloudtrace.detection.sensitive-bucket}") String sensitiveBucket) {
        this.sensitiveBucket = sensitiveBucket;
    }

    @Override
    public String ruleId() {
        return RULE_ID;
    }

    @Override
    public Optional<RuleMatch> evaluate(CloudEvent event) {
        if (!"GetObject".equals(event.getAction())) {
            return Optional.empty();
        }
        JsonNode params = EventParameters.of(event);
        String bucket = EventParameters.text(params, "bucketName");
        boolean matches = sensitiveBucket.equals(bucket)
                || (bucket == null && event.getResource() != null
                && event.getResource().startsWith("arn:aws:s3:::" + sensitiveBucket + "/"));
        if (!matches) {
            return Optional.empty();
        }
        String reason = String.format(
                "%s read object '%s' from the designated sensitive bucket '%s' from %s at %s.",
                event.getPrincipal(), EventParameters.orUnknown(EventParameters.text(params, "key")), sensitiveBucket,
                EventParameters.orUnknown(event.getSourceIp()), event.getTimestamp());
        return Optional.of(new RuleMatch(
                "Sensitive S3 object accessed",
                "An object was read from the S3 bucket designated as sensitive for this investigation.",
                Severity.HIGH,
                MitreCatalog.DATA_FROM_CLOUD_STORAGE.name(),
                MitreCatalog.DATA_FROM_CLOUD_STORAGE.id(),
                reason));
    }
}
