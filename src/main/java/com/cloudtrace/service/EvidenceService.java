package com.cloudtrace.service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import com.cloudtrace.dto.EvidenceResponse;
import com.cloudtrace.dto.ParseStatistics;
import com.cloudtrace.dto.VerificationResponse;
import com.cloudtrace.exception.EvidenceStorageException;
import com.cloudtrace.exception.InvalidEvidenceException;
import com.cloudtrace.exception.ResourceNotFoundException;
import com.cloudtrace.model.Evidence;
import com.cloudtrace.model.IntegrityStatus;
import com.cloudtrace.repository.EvidenceRepository;

/**
 * Evidence acquisition and integrity verification:
 * validate upload -> store original -> SHA-256 of the STORED file -> save metadata -> parse.
 * Parsing always reads the preserved copy, never the upload stream.
 * The file extension selects the source: .json is CloudTrail, .log or .txt is VPC Flow Logs (Stage 11).
 */
@Service
public class EvidenceService {

    private static final Logger log = LoggerFactory.getLogger(EvidenceService.class);

    private final CaseService caseService;
    private final EvidenceStorageService storageService;
    private final HashService hashService;
    private final EvidenceRepository evidenceRepository;
    private final CloudTrailParserService parserService;
    private final VpcFlowLogParserService flowLogParserService;

    public EvidenceService(CaseService caseService, EvidenceStorageService storageService,
                           HashService hashService, EvidenceRepository evidenceRepository,
                           CloudTrailParserService parserService, VpcFlowLogParserService flowLogParserService) {
        this.caseService = caseService;
        this.storageService = storageService;
        this.hashService = hashService;
        this.evidenceRepository = evidenceRepository;
        this.parserService = parserService;
        this.flowLogParserService = flowLogParserService;
    }

    /**
     * Preserves, hashes and parses one evidence file in a single transaction. If parsing rejects
     * the file (for example no Records array), the metadata insert is rolled back and the stored
     * file is removed, so nothing half-acquired remains.
     */
    @Transactional
    public EvidenceResponse acquire(Long caseId, MultipartFile file) {
        caseService.getCase(caseId); // 404 if the case does not exist
        String originalName = validate(file);
        boolean flowLog = isFlowLog(originalName);
        String evidenceType = flowLog ? Evidence.TYPE_VPC_FLOW_LOG : Evidence.TYPE_CLOUDTRAIL_JSON;

        String relativePath = storageService.store(caseId, file, flowLog ? ".log" : ".json");
        return preserveAndParse(caseId, originalName, evidenceType, relativePath, null);
    }

    /**
     * Stage 13: preserves CloudTrail records that CloudTrace retrieved itself through the AWS API.
     * Same pipeline as an upload (store, hash the stored copy, save, parse), but the evidence is
     * marked AWS_API and records how it was obtained.
     */
    @Transactional
    public EvidenceResponse acquireFromAws(Long caseId, String fileName, byte[] content, String sourceDetail) {
        caseService.getCase(caseId);
        String relativePath = storageService.store(caseId, content, ".json");
        return preserveAndParse(caseId, fileName, Evidence.TYPE_CLOUDTRAIL_JSON, relativePath, sourceDetail);
    }

    private EvidenceResponse preserveAndParse(Long caseId, String fileName, String evidenceType, String relativePath,
                                              String apiSourceDetail) {
        try {
            Path stored = storageService.resolve(relativePath);
            String sha256 = hashService.sha256(stored);
            Evidence evidence = evidenceRepository.save(new Evidence(caseId, fileName, evidenceType, sha256,
                    Files.size(stored), relativePath, Instant.now()));
            evidence.setEvidenceNumber(String.format("EVD-%03d", evidence.getId()));
            if (apiSourceDetail != null) {
                evidence.markApiAcquired(apiSourceDetail);
            }

            ParseStatistics parsing = Evidence.TYPE_VPC_FLOW_LOG.equals(evidenceType)
                    ? flowLogParserService.parse(evidence) : parserService.parse(evidence);
            return EvidenceResponse.from(evidence, parsing);
        } catch (IOException ex) {
            storageService.deleteQuietly(relativePath);
            throw new EvidenceStorageException("Could not hash the stored evidence file.", ex);
        } catch (RuntimeException ex) {
            storageService.deleteQuietly(relativePath);
            throw ex;
        }
    }

    /** Stage 15: the case's evidence items, oldest first, for the dashboard. */
    @Transactional(readOnly = true)
    public List<EvidenceResponse> list(Long caseId) {
        caseService.getCase(caseId);
        return evidenceRepository.findByCaseIdOrderByIdAsc(caseId).stream().map(EvidenceResponse::from).toList();
    }

    @Transactional
    public VerificationResponse verify(Long evidenceId) {
        Evidence evidence = evidenceRepository.findById(evidenceId)
                .orElseThrow(() -> new ResourceNotFoundException("Evidence " + evidenceId + " does not exist."));

        Path stored = storageService.resolve(evidence.getRawFilePath());
        IntegrityStatus status;
        String computed = null;
        String message;

        if (!Files.exists(stored)) {
            status = IntegrityStatus.MISSING;
            message = "The preserved file could not be found. Integrity cannot be confirmed.";
        } else {
            try {
                computed = hashService.sha256(stored);
                if (computed.equals(evidence.getSha256())) {
                    status = IntegrityStatus.VERIFIED;
                    message = "Recomputed SHA-256 matches the hash recorded at acquisition.";
                } else {
                    status = IntegrityStatus.TAMPERED;
                    message = "Recomputed SHA-256 does NOT match the hash recorded at acquisition.";
                }
            } catch (IOException ex) {
                log.warn("Evidence {} could not be read for verification", evidenceId, ex);
                status = IntegrityStatus.UNREADABLE;
                message = "The preserved file exists but could not be read. Integrity cannot be confirmed.";
            }
        }

        evidence.setIntegrityStatus(status);
        return new VerificationResponse(evidence.getId(), evidence.getEvidenceNumber(), status.name(),
                evidence.getSha256(), computed, Instant.now(), message);
    }

    private static boolean isFlowLog(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        return lower.endsWith(".log") || lower.endsWith(".txt");
    }

    /** Validates the upload and returns a safe display name (no directory parts). */
    private static String validate(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new InvalidEvidenceException(HttpStatus.BAD_REQUEST, "The uploaded evidence file is empty.");
        }
        String cleaned = StringUtils.getFilename(StringUtils.cleanPath(
                file.getOriginalFilename() == null ? "" : file.getOriginalFilename().replace('\\', '/')));
        if (cleaned == null || cleaned.isBlank()) {
            cleaned = "evidence.json";
        }
        String lower = cleaned.toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".json") && !isFlowLog(lower)) {
            throw new InvalidEvidenceException(HttpStatus.UNSUPPORTED_MEDIA_TYPE,
                    "Only .json (CloudTrail) or .log/.txt (VPC Flow Logs, default format) evidence files are accepted.");
        }
        return cleaned.length() > 255 ? cleaned.substring(cleaned.length() - 255) : cleaned;
    }
}
