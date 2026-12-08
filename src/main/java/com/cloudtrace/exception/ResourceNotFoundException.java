package com.cloudtrace.exception;

/**
 * Thrown when a case, evidence item or other record with the requested id does not exist.
 * Mapped to HTTP 404 by GlobalExceptionHandler.
 */
public class ResourceNotFoundException extends RuntimeException {

    public ResourceNotFoundException(String message) {
        super(message);
    }
}
