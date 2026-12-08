package com.cloudtrace.service;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import com.cloudtrace.exception.EvidenceStorageException;

/**
 * Owns the evidence store directory. Files are written under server-generated names
 * (case-{caseId}/{uuid}.json) so the uploaded filename can never choose the destination,
 * and every resolved path is checked to stay inside the store root.
 */
@Service
public class EvidenceStorageService {

    private static final Logger log = LoggerFactory.getLogger(EvidenceStorageService.class);

    private final Path root;

    public EvidenceStorageService(@Value("${cloudtrace.evidence-store}") String evidenceStore) {
        this.root = Paths.get(evidenceStore).toAbsolutePath().normalize();
    }

    /**
     * Writes the upload to a new file and returns its path relative to the store root.
     * Never overwrites an existing file.
     */
    public String store(Long caseId, MultipartFile file) {
        return store(caseId, file, ".json");
    }

    /** Stores the upload under a server-generated name with the given extension (".json", ".log"). */
    public String store(Long caseId, MultipartFile file, String extension) {
        try (InputStream in = file.getInputStream()) {
            return store(caseId, in, extension);
        } catch (IOException ex) {
            throw new EvidenceStorageException("Could not store the evidence file.", ex);
        }
    }

    /** Stores content obtained by CloudTrace itself (Stage 13, AWS API) the same way as an upload. */
    public String store(Long caseId, byte[] content, String extension) {
        return store(caseId, new ByteArrayInputStream(content), extension);
    }

    private String store(Long caseId, InputStream in, String extension) {
        String relative = "case-" + caseId + "/" + UUID.randomUUID() + extension;
        Path target = resolve(relative);
        try {
            Files.createDirectories(target.getParent());
            Files.copy(in, target); // fails if the target already exists
            return relative;
        } catch (IOException ex) {
            throw new EvidenceStorageException("Could not store the evidence file.", ex);
        }
    }

    /**
     * Turns a stored relative path into an absolute path, refusing anything outside the root.
     */
    public Path resolve(String relativePath) {
        Path resolved = root.resolve(relativePath).normalize();
        if (!resolved.startsWith(root)) {
            throw new EvidenceStorageException("Refusing to access a path outside the evidence store.", null);
        }
        return resolved;
    }

    /** Best-effort cleanup when acquisition fails after the file was written. */
    public void deleteQuietly(String relativePath) {
        try {
            Files.deleteIfExists(resolve(relativePath));
        } catch (IOException | RuntimeException ex) {
            log.warn("Could not remove partially acquired evidence file {}", relativePath, ex);
        }
    }
}
