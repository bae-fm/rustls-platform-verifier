package org.rustls.platformverifier

import org.junit.Assert.assertEquals
import org.junit.Test
import java.security.cert.CertPathValidatorException

class RevocationFailureStatusTests {
    private fun status(reason: CertPathValidatorException.Reason): String {
        val method = Class.forName("org.rustls.platformverifier.CertificateVerifierKt")
            .getDeclaredMethod(
                "revocationFailureStatus",
                CertPathValidatorException.Reason::class.java
            )
        method.isAccessible = true
        return (method.invoke(null, reason) as Enum<*>).name
    }

    @Test
    fun unavailableRevocationInformationSoftFailsWithoutClaimingRevocation() {
        assertEquals(
            "Ok",
            status(CertPathValidatorException.BasicReason.UNSPECIFIED)
        )
        assertEquals(
            "Ok",
            status(
                CertPathValidatorException.BasicReason.UNDETERMINED_REVOCATION_STATUS
            )
        )
    }

    @Test
    fun confirmedRevocationRemainsRejected() {
        assertEquals(
            "Revoked",
            status(CertPathValidatorException.BasicReason.REVOKED)
        )
    }

    @Test
    fun everyOtherCertificateFailureRemainsRejected() {
        val failures = mapOf(
            CertPathValidatorException.BasicReason.EXPIRED to "Expired",
            CertPathValidatorException.BasicReason.NOT_YET_VALID to "Expired",
            CertPathValidatorException.BasicReason.INVALID_SIGNATURE to "UnknownCert",
            CertPathValidatorException.BasicReason.ALGORITHM_CONSTRAINED to "UnknownCert"
        )

        failures.forEach { (reason, expected) ->
            assertEquals(expected, status(reason))
        }
    }
}
