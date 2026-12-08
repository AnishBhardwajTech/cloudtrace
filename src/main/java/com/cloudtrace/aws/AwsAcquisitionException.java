package com.cloudtrace.aws;

import org.springframework.http.HttpStatus;

import com.cloudtrace.exception.InvalidEvidenceException;

/**
 * A live AWS acquisition that could not run: feature disabled (503), bad request (400) or an AWS
 * error (502). Extends InvalidEvidenceException so GlobalExceptionHandler returns the status as is.
 */
public class AwsAcquisitionException extends InvalidEvidenceException {

    public AwsAcquisitionException(HttpStatus status, String message) {
        super(status, message);
    }
}
