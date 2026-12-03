package dev.joaofranco.secureroute;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.fields;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.library.GeneralCodingRules.NO_CLASSES_SHOULD_USE_FIELD_INJECTION;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;

import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;
import java.util.Calendar;
import java.util.Date;

@AnalyzeClasses(packages = "dev.joaofranco.secureroute", importOptions = ImportOption.DoNotIncludeTests.class)
class ArchitectureTest {

    @ArchTest
    static final ArchRule domainMustNotDependOnFrameworksOrAdapters = noClasses()
            .that()
            .resideInAPackage("..domain..")
            .should()
            .dependOnClassesThat()
            .resideInAnyPackage(
                    "org.springframework..",
                    "jakarta.persistence..",
                    "jakarta.servlet..",
                    "..application..",
                    "..adapter..")
            .allowEmptyShould(true)
            .because("Domain models and rules must stay pure Java 21 (ADR-002)");

    @ArchTest
    static final ArchRule applicationMustNotDependOnAdaptersOrWebOrJpa = noClasses()
            .that()
            .resideInAPackage("..application..")
            .should()
            .dependOnClassesThat()
            .resideInAnyPackage("..adapter..", "jakarta.persistence..", "jakarta.servlet..")
            .allowEmptyShould(true)
            .because("Application services depend only on domain and ports (ADR-002)");

    @ArchTest
    static final ArchRule eligibilityMustNotAccessIamInternals = noClasses()
            .that()
            .resideInAPackage("..eligibility..")
            .should()
            .dependOnClassesThat()
            .resideInAnyPackage("..iam.domain..", "..iam.application..", "..iam.adapter.outbound..")
            .allowEmptyShould(true)
            .because("Modules communicate only through explicit public contracts (ADR-002)");

    @ArchTest
    static final ArchRule noFieldInjectionAllowed =
            NO_CLASSES_SHOULD_USE_FIELD_INJECTION.allowEmptyShould(true).because("Always use constructor injection");

    @ArchTest
    static final ArchRule noLegacyDateTypes = fields().should()
            .notHaveRawType(Date.class)
            .andShould()
            .notHaveRawType(Calendar.class)
            .allowEmptyShould(true)
            .because("Use java.time types (Instant, LocalDate) with injected Clock");

    @ArchTest
    static final ArchRule modulesShouldBeFreeOfCycles = slices().matching("dev.joaofranco.secureroute.(*)..")
            .should()
            .beFreeOfCycles()
            .allowEmptyShould(true)
            .because("Bounded contexts must remain acyclic");
}
