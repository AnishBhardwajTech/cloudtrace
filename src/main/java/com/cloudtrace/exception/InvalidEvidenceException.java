package com.cloudtrace.exception;

import org.springframework.http.HttpStatus;

/**
 * Thrown when an uploaded evidence file is rejected (empty, wrong type, ...).
 * Carries the HTTP status that GlobalExceptionHandler should return.
 */
public class InvalidEvidenceException extends RuntimeException {

    private final HttpStatus status;

    public InvalidEvidenceException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }

    public HttpStatus getStatus() {
        return status;
    }
}
