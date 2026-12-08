package com.cloudtrace.report;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.cloudtrace.detection.MitreCatalog;
import com.cloudtrace.dto.CloudEventResponse;
import com.cloudtrace.dto.FindingResponse;
import com.cloudtrace.dto.IncidentResponse;
import com.cloudtrace.dto.RiskResponse;
import com.cloudtrace.dto.SummaryResponse;
import com.cloudtrace.model.Evidence;
import com.cloudtrace.repository.EvidenceRepository;
import com.cloudtrace.risk.RiskScorer;
import com.cloudtrace.service.AnalysisService;
import com.cloudtrace.service.RiskService;
import com.cloudtrace.service.SummaryService;
import com.cloudtrace.service.TimelineService;
import com.lowagie.text.Document;
import com.lowagie.text.DocumentException;
import com.lowagie.text.Element;
import com.lowagie.text.Font;
import com.lowagie.text.PageSize;
import com.lowagie.text.Paragraph;
import com.lowagie.text.Phrase;
import com.lowagie.text.Rectangle;
import com.lowagie.text.pdf.BaseFont;
import com.lowagie.text.pdf.ColumnText;
import com.lowagie.text.pdf.PdfContentByte;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfPageEventHelper;
import com.lowagie.text.pdf.PdfTemplate;
import com.lowagie.text.pdf.PdfWriter;

/**
 * Builds the PDF forensic report for a case (Stage 12). Read-only: it reuses the summary, risk,
 * finding, incident and timeline views, so the PDF always says what the API says. It never runs
 * analysis or verification itself; the report states when each status was last recorded.
 */
@Service
public class ReportService {

    private static final DateTimeFormatter UTC = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'")
            .withZone(ZoneOffset.UTC);
    /** Table cells: UTC without the suffix, to keep columns narrow. */
    private static final DateTimeFormatter UTC_SHORT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneOffset.UTC);

    private static final Color HEADER_BG = new Color(0x1F, 0x2A, 0x44);
    private static final Color ROW_ALT = new Color(0xF2, 0xF4, 0xF8);
    private static final Font TITLE = new Font(Font.HELVETICA, 20, Font.BOLD, HEADER_BG);
    private static final Font H1 = new Font(Font.HELVETICA, 13, Font.BOLD, HEADER_BG);
    private static final Font H2 = new Font(Font.HELVETICA, 10, Font.BOLD);
    private static final Font BODY = new Font(Font.HELVETICA, 9);
    private static final Font SMALL = new Font(Font.HELVETICA, 7.5f);
    private static final Font SMALL_BOLD = new Font(Font.HELVETICA, 7.5f, Font.BOLD, Color.WHITE);
    private static final Font MONO = new Font(Font.COURIER, 7);

    private final SummaryService summaryService;
    private final RiskService riskService;
    private final AnalysisService analysisService;
    private final TimelineService timelineService;
    private final EvidenceRepository evidenceRepository;

    public ReportService(SummaryService summaryService, RiskService riskService, AnalysisService analysisService,
                         TimelineService timelineService, EvidenceRepository evidenceRepository) {
        this.summaryService = summaryService;
        this.riskService = riskService;
        this.analysisService = analysisService;
        this.timelineService = timelineService;
        this.evidenceRepository = evidenceRepository;
    }

    @Transactional(readOnly = true)
    public ReportDocument generate(Long caseId) {
        SummaryResponse summary = summaryService.summary(caseId); // 404 if the case does not exist
        RiskResponse risk = riskService.risk(caseId);
        List<FindingResponse> findings = analysisService.findings(caseId);
        List<CloudEventResponse> timeline = timelineService.timeline(caseId);
        List<Evidence> evidence = evidenceRepository.findByCaseIdOrderByIdAsc(caseId);
        Instant generatedAt = Instant.now();

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Document doc = new Document(PageSize.A4, 36, 36, 42, 42);
        try {
            PdfWriter writer = PdfWriter.getInstance(doc, out);
            writer.setPageEvent(new Footer(summary.caseNumber(), generatedAt));
            doc.addTitle("CloudTrace forensic report " + summary.caseNumber());
            doc.addCreator("CloudTrace");
            doc.open();

            cover(doc, summary, risk, generatedAt);
            evidenceSection(doc, evidence);
            incidentSection(doc, summary.incidents());
            findingSection(doc, findings);
            mitreSection(doc, risk);
            timelineSection(doc, timeline, findings, evidence);
            methodSection(doc, summary);
            doc.close();
        } catch (DocumentException ex) {
            throw new IllegalStateException("Could not build the PDF report.", ex);
        }
        byte[] bytes = out.toByteArray();
        return new ReportDocument(bytes, sha256(bytes), "CloudTrace-" + summary.caseNumber() + "-report.pdf");
    }

    // ---- sections ---------------------------------------------------------------------------

    private void cover(Document doc, SummaryResponse s, RiskResponse risk, Instant generatedAt) {
        doc.add(new Paragraph("CloudTrace Forensic Report", TITLE));
        doc.add(new Paragraph("Post-incident AWS cloud forensics. Generated " + UTC.format(generatedAt) + ".", BODY));
        doc.add(spacer());

        PdfPTable t = keyValueTable();
        kv(t, "Case", s.caseNumber() + "  " + s.caseName());
        kv(t, "Investigator", s.investigator());
        kv(t, "Case status", s.status());
        kv(t, "Overall risk", risk.riskScore() + " / 100  " + risk.riskLevel());
        kv(t, "Risk basis", risk.basis());
        kv(t, "Suspected principal", value(s.suspectedPrincipal()) + "  (" + s.suspectedPrincipalBasis() + ")");
        kv(t, "Reported suspect", value(s.reportedSuspectedUser()));
        kv(t, "Evidence items", String.valueOf(s.evidenceCount()) + "  " + nonZero(s.integrityStatusCounts()));
        kv(t, "Normalized events", s.eventCount() + " (" + s.suspiciousEventCount() + " suspicious)");
        kv(t, "Findings", s.findingCount() + "  " + nonZero(s.findingSeverityBreakdown()));
        kv(t, "Incidents", String.valueOf(s.incidentCount()));
        kv(t, "Affected services", s.affectedServices().isEmpty() ? "none" : String.join(", ", s.affectedServices()));
        kv(t, "ATT&CK tactics", s.tacticsObserved().isEmpty() ? "none" : String.join(", ", s.tacticsObserved()));
        doc.add(t);
        doc.add(spacer());
        doc.add(new Paragraph("Incidents in this report are probable, rule-based correlations that require "
                + "investigator review. They do not prove malicious intent.", SMALL));
    }

    private void evidenceSection(Document doc, List<Evidence> evidence) {
        heading(doc, "1. Evidence and integrity");
        doc.add(new Paragraph("SHA-256 recorded at acquisition, computed from the preserved copy. Integrity status is "
                + "the last recorded result of POST /api/evidence/{id}/verify; verify again before issuing this report.",
                SMALL));
        if (evidence.isEmpty()) {
            doc.add(new Paragraph("No evidence acquired.", BODY));
            return;
        }
        PdfPTable t = table(new float[] {9, 21, 18, 17, 9, 11, 15}, "Evidence", "File", "Type", "Acquired",
                "Size (bytes)", "Integrity", "Mode");
        int row = 0;
        for (Evidence e : evidence) {
            row(t, row++, e.getEvidenceNumber(), e.getFileName(), e.getEvidenceType(), UTC.format(e.getAcquiredAt()),
                    String.valueOf(e.getSizeBytes()), e.getIntegrityStatus().name(), e.getAcquisitionMode());
            PdfPCell hash = new PdfPCell(new Phrase("SHA-256 " + e.getSha256(), MONO));
            hash.setColspan(7);
            hash.setBorderColor(Color.LIGHT_GRAY);
            hash.setPadding(3);
            t.addCell(hash);
        }
        doc.add(t);
    }

    private void incidentSection(Document doc, List<IncidentResponse> incidents) {
        heading(doc, "2. Incidents");
        if (incidents.isEmpty()) {
            doc.add(new Paragraph("No incidents. Run POST /api/cases/{id}/analyze if analysis has not been run.", BODY));
            return;
        }
        for (IncidentResponse i : incidents) {
            doc.add(new Paragraph(i.incidentNumber() + "  " + i.classification(), H2));
            PdfPTable t = keyValueTable();
            kv(t, "Severity / confidence", i.severity() + " / " + i.confidence() + "  (" + i.confidenceNote() + ")");
            kv(t, "Risk", i.riskScore() + " / 100  " + i.riskLevel());
            kv(t, "Principal", i.principal());
            kv(t, "Window", time(i.firstEventAt()) + "  to  " + time(i.lastEventAt()) + " UTC");
            kv(t, "ATT&CK tactics", String.join(", ", i.tactics()));
            kv(t, "Status", i.status());
            kv(t, "Reason", i.reason());
            doc.add(t);
            PdfPTable linked = table(new float[] {10, 9, 30, 10, 18, 9, 14}, "Finding", "Rule", "Title", "Severity",
                    "Time (UTC)", "Evidence", "Record");
            int row = 0;
            for (IncidentResponse.LinkedFinding f : i.linkedFindings()) {
                row(linked, row++, f.findingNumber(), f.ruleId(), f.title(), f.severity(), time(f.timestamp()),
                        value(f.evidenceNumber()), "rawEventIndex " + f.rawEventIndex());
            }
            doc.add(linked);
            doc.add(spacer());
        }
    }

    private void findingSection(Document doc, List<FindingResponse> findings) {
        heading(doc, "3. Findings");
        if (findings.isEmpty()) {
            doc.add(new Paragraph("No findings.", BODY));
            return;
        }
        PdfPTable t = table(new float[] {9, 8, 20, 9, 10, 14, 14, 9, 7}, "Finding", "Rule", "Title", "Severity", "Risk",
                "Time (UTC)", "Principal", "MITRE", "Incident");
        int row = 0;
        for (FindingResponse f : findings) {
            row(t, row++, f.findingNumber(), f.ruleId(), f.title(), f.severity(), f.riskScore() + " " + f.riskLevel(),
                    time(f.timestamp()), value(f.principal()), value(f.mitreTechniqueId()),
                    f.incidentId() == null ? "-" : "yes");
            PdfPCell reason = new PdfPCell(new Phrase(f.reason() + "  [" + f.evidenceNumber() + ", rawEventIndex "
                    + f.rawEventIndex() + "]", SMALL));
            reason.setColspan(9);
            reason.setBorderColor(Color.LIGHT_GRAY);
            reason.setPadding(3);
            t.addCell(reason);
        }
        doc.add(t);
    }

    private void mitreSection(Document doc, RiskResponse risk) {
        heading(doc, "4. MITRE ATT&CK coverage");
        doc.add(new Paragraph("Techniques checked on attack.mitre.org (" + risk.attackVersion() + ", "
                + risk.mitreCheckedOn() + ").", SMALL));
        if (risk.tacticCoverage().isEmpty()) {
            doc.add(new Paragraph("No tactics observed.", BODY));
            return;
        }
        PdfPTable t = table(new float[] {20, 55, 25}, "Tactic", "Techniques", "Findings");
        int row = 0;
        for (RiskResponse.TacticCoverage c : risk.tacticCoverage()) {
            row(t, row++, c.tactic(), String.join("\n", c.techniques()), String.join(", ", c.findingNumbers()));
        }
        doc.add(t);
    }

    private void timelineSection(Document doc, List<CloudEventResponse> timeline, List<FindingResponse> findings,
                                 List<Evidence> evidence) {
        heading(doc, "5. Timeline");
        doc.add(new Paragraph("All normalized events in time order. All times are UTC. Rows marked * are referenced by a finding.",
                SMALL));
        if (timeline.isEmpty()) {
            doc.add(new Paragraph("No events.", BODY));
            return;
        }
        Set<Long> suspicious = new HashSet<>();
        findings.forEach(f -> suspicious.add(f.eventId()));
        Map<Long, String> evidenceNumbers = new HashMap<>();
        evidence.forEach(e -> evidenceNumbers.put(e.getId(), e.getEvidenceNumber()));
        PdfPTable t = table(new float[] {3, 16, 15, 8, 19, 17, 12, 10}, "", "Time (UTC)", "Source", "Service", "Action",
                "Principal", "Source IP", "Evidence");
        int row = 0;
        for (CloudEventResponse e : timeline) {
            row(t, row++, suspicious.contains(e.id()) ? "*" : "", time(e.timestamp()), e.sourceType(), value(e.service()),
                    e.action(), value(e.principal()), value(e.sourceIp()), evidenceNumbers.getOrDefault(e.evidenceId(), "?") + " #" + e.rawEventIndex());
        }
        doc.add(t);
    }

    private void methodSection(Document doc, SummaryResponse s) {
        heading(doc, "6. Method, risk formula and limitations");
        for (String line : RiskScorer.FORMULA) {
            doc.add(bullet(line));
        }
        doc.add(bullet("MITRE ATT&CK mappings: " + MitreCatalog.ATTACK_VERSION + ", checked " + MitreCatalog.CHECKED_ON
                + ". Mappings are per rule and describe the behaviour detected, not attribution."));
        doc.add(bullet("VPC Flow Logs show that a connection was allowed and how much data moved, not its content "
                + "or whether a login succeeded. The default format does not name the security group."));
        for (String note : s.notes()) {
            doc.add(bullet(note));
        }
        doc.add(bullet("The SHA-256 of this PDF is returned in the X-Report-SHA256 response header when it is "
                + "downloaded. Record it with the report to show later that the report itself was not altered."));
    }

    // ---- helpers ----------------------------------------------------------------------------

    private static void heading(Document doc, String text) {
        Paragraph p = new Paragraph(text, H1);
        p.setSpacingBefore(12);
        p.setSpacingAfter(4);
        doc.add(p);
    }

    private static Paragraph spacer() {
        return new Paragraph(" ", SMALL);
    }

    private static Paragraph bullet(String text) {
        Paragraph p = new Paragraph("- " + text, BODY);
        p.setIndentationLeft(8);
        p.setSpacingAfter(2);
        return p;
    }

    private static PdfPTable keyValueTable() {
        PdfPTable t = new PdfPTable(new float[] {26, 74});
        t.setWidthPercentage(100);
        t.setSpacingBefore(4);
        return t;
    }

    private static void kv(PdfPTable t, String key, String value) {
        PdfPCell k = new PdfPCell(new Phrase(key, new Font(Font.HELVETICA, 9, Font.BOLD)));
        k.setBackgroundColor(ROW_ALT);
        k.setBorderColor(Color.LIGHT_GRAY);
        k.setPadding(4);
        PdfPCell v = new PdfPCell(new Phrase(value(value), BODY));
        v.setBorderColor(Color.LIGHT_GRAY);
        v.setPadding(4);
        t.addCell(k);
        t.addCell(v);
    }

    private static PdfPTable table(float[] widths, String... headers) {
        PdfPTable t = new PdfPTable(widths);
        t.setWidthPercentage(100);
        t.setSpacingBefore(4);
        t.setHeaderRows(1);
        for (String h : headers) {
            PdfPCell c = new PdfPCell(new Phrase(h, SMALL_BOLD));
            c.setBackgroundColor(HEADER_BG);
            c.setBorderColor(HEADER_BG);
            c.setPadding(3);
            t.addCell(c);
        }
        return t;
    }

    private static void row(PdfPTable t, int index, String... values) {
        for (String v : values) {
            PdfPCell c = new PdfPCell(new Phrase(v == null ? "-" : v, SMALL));
            c.setBorderColor(Color.LIGHT_GRAY);
            c.setPadding(3);
            if (index % 2 == 1) {
                c.setBackgroundColor(ROW_ALT);
            }
            t.addCell(c);
        }
    }

    private static String nonZero(Map<String, Long> counts) {
        StringBuilder sb = new StringBuilder();
        counts.forEach((k, v) -> {
            if (v > 0) {
                sb.append(sb.length() == 0 ? "(" : ", ").append(k).append(' ').append(v);
            }
        });
        return sb.length() == 0 ? "" : sb.append(')').toString();
    }

    private static String time(Instant t) {
        return t == null ? "-" : UTC_SHORT.format(t);
    }

    private static String value(String v) {
        return v == null || v.isBlank() ? "-" : v;
    }

    static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 not available", ex);
        }
    }

    /** "CASE-001  generated ...  Page X of Y" on every page; Y is filled in when the document closes. */
    private static final class Footer extends PdfPageEventHelper {

        private final String caseNumber;
        private final Instant generatedAt;
        private PdfTemplate total;
        private BaseFont font;

        Footer(String caseNumber, Instant generatedAt) {
            this.caseNumber = caseNumber;
            this.generatedAt = generatedAt;
        }

        @Override
        public void onOpenDocument(PdfWriter writer, Document document) {
            total = writer.getDirectContent().createTemplate(30, 10);
            try {
                font = BaseFont.createFont(BaseFont.HELVETICA, BaseFont.WINANSI, BaseFont.NOT_EMBEDDED);
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        }

        @Override
        public void onEndPage(PdfWriter writer, Document document) {
            PdfContentByte cb = writer.getDirectContent();
            Rectangle page = document.getPageSize();
            String left = "CloudTrace  " + caseNumber + "  generated " + UTC.format(generatedAt);
            ColumnText.showTextAligned(cb, Element.ALIGN_LEFT, new Phrase(left, SMALL), document.left(), 24, 0);
            String pageText = "Page " + writer.getPageNumber() + " of ";
            float x = page.getRight() - document.rightMargin() - 30 - font.getWidthPoint(pageText, 7.5f);
            cb.beginText();
            cb.setFontAndSize(font, 7.5f);
            cb.setTextMatrix(x, 24);
            cb.showText(pageText);
            cb.endText();
            cb.addTemplate(total, x + font.getWidthPoint(pageText, 7.5f), 24);
        }

        @Override
        public void onCloseDocument(PdfWriter writer, Document document) {
            total.beginText();
            total.setFontAndSize(font, 7.5f);
            total.setTextMatrix(0, 0);
            total.showText(String.valueOf(writer.getPageNumber() - 1)); // the writer has already moved past the last page
            total.endText();
        }
    }
}
