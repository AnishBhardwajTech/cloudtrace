package com.cloudtrace.report;

/**
 * A generated case report: the PDF bytes, their SHA-256 (sent as the X-Report-SHA256 header so
 * the copy an investigator keeps can be checked later) and a download file name.
 */
public record ReportDocument(byte[] content, String sha256, String fileName) {
}
