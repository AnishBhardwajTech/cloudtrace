package com.cloudtrace.model;

/**
 * Integrity state of a preserved evidence file.
 * PRESERVED: stored and hashed at acquisition, not yet re-verified.
 * VERIFIED / TAMPERED: result of the last re-hash comparison.
 * MISSING / UNREADABLE: the stored file could not be checked, so integrity is NOT confirmed.
 */
public enum IntegrityStatus {
    PRESERVED,
    VERIFIED,
    TAMPERED,
    MISSING,
    UNREADABLE
}
