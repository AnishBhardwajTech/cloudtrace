package com.cloudtrace;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.cloudtrace.detection.MitreCatalog;
import com.cloudtrace.detection.MitreTechnique;

class MitreCatalogTests {

    @Test
    void everyRuleHasAWellFormedTechnique() {
        assertThat(MitreCatalog.byRule()).containsOnlyKeys("CT-N001", "CT-N002",
                "CT-R001", "CT-R002", "CT-R003", "CT-R004", "CT-R005");
        for (MitreTechnique t : MitreCatalog.byRule().values()) {
            assertThat(t.id()).matches("T\\d{4}(\\.\\d{3})?");
            assertThat(t.url()).isEqualTo("https://attack.mitre.org/techniques/" + t.id().replace('.', '/') + "/");
            assertThat(t.tactics()).isNotEmpty().allMatch(MitreCatalog.TACTIC_ORDER::contains);
            assertThat(MitreCatalog.byId(t.id())).isEqualTo(t);
        }
    }

    @Test
    void mappingMatchesAttackV20() {
        assertThat(MitreCatalog.forRule("CT-R001").id()).isEqualTo("T1098.001");
        assertThat(MitreCatalog.forRule("CT-R002").id()).isEqualTo("T1098.003");
        assertThat(MitreCatalog.forRule("CT-R003").id()).isEqualTo("T1686.001");
        assertThat(MitreCatalog.forRule("CT-R003").previousId()).isEqualTo("T1562.007");
        assertThat(MitreCatalog.forRule("CT-R004").id()).isEqualTo("T1530");
        assertThat(MitreCatalog.forRule("CT-R005").id()).isEqualTo("T1685.002");
        assertThat(MitreCatalog.forRule("CT-R005").previousId()).isEqualTo("T1562.008");
        assertThat(MitreCatalog.forRule("CT-N001").id()).isEqualTo("T1133");
        assertThat(MitreCatalog.forRule("CT-N002").id()).isEqualTo("T1048");
        assertThat(MitreCatalog.sortTactics(List.of("Collection", "Persistence", "Defense Impairment", "Persistence")))
                .containsExactly("Persistence", "Defense Impairment", "Collection");
    }
}
