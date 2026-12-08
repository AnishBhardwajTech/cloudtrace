package com.cloudtrace.exception;

/**
 * Thrown when the evidence store cannot write or read a file. Mapped to HTTP 500 with a
 * generic message; the cause (which may contain paths) is only logged server-side.
 */
public class EvidenceStorageException extends RuntimeException {

    public EvidenceStorageException(String message, Throwable cause) {
        super(message, cause);
    }
}
