package org.rustls.platformverifier

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class RevocationFailureStatusTests {
    // Self-signed fixtures, differing only in which revocation address they name.
    private val noRevocationSource = """
-----BEGIN CERTIFICATE-----
MIIBKDCB0AIJALmC0MhvIjILMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMMEW5vbmUu
ZXhhbXBsZS50ZXN0MCAXDTI2MTExMzIyNTQyOFoYDzIxMjYxMDIwMjI1NDI4WjAc
MRowGAYDVQQDDBFub25lLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49
AwEHA0IABLPL8HSI75nZHq/+0vbEnS87kirGIRATa9qmRZRofmGTg3zu9Vqf0OEL
mrgFvjdoaDKhMawwW22BpXQquLSHKYEwCgYIKoZIzj0EAwIDRwAwRAIgJOl5TnOM
a71IixA3AyZAwPM432IW6qtLDxrkksLDkYQCIE9YSTIQhBWcSTsVKuukjMbuPkRk
mlJsqY1K7KPXOQF5
-----END CERTIFICATE-----
"""

    private val ocspOnly = """
-----BEGIN CERTIFICATE-----
MIIBaTCCAQ+gAwIBAgIJANPzhhKC8pSYMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMM
EW9jc3AuZXhhbXBsZS50ZXN0MCAXDTI2MTExMzIyNTQyOFoYDzIxMjYxMDIwMjI1
NDI4WjAcMRowGAYDVQQDDBFvY3NwLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEG
CCqGSM49AwEHA0IABLPL8HSI75nZHq/+0vbEnS87kirGIRATa9qmRZRofmGTg3zu
9Vqf0OELmrgFvjdoaDKhMawwW22BpXQquLSHKYGjODA2MDQGCCsGAQUFBwEBBCgw
JjAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZXhhbXBsZS50ZXN0MAoGCCqGSM49
BAMCA0gAMEUCIEy2EVutzj88juj9jNBToTnYYDUUuXeyIK3wT9cJMuZZAiEA9CDT
Tm7HExluQICfF/Yil5r1aetakPmBg0lvOAYQDR0=
-----END CERTIFICATE-----
"""

    private val crlOnly = """
-----BEGIN CERTIFICATE-----
MIIBYTCCAQegAwIBAgIJAM94JyMI+x0qMAoGCCqGSM49BAMCMBsxGTAXBgNVBAMM
EGNybC5leGFtcGxlLnRlc3QwIBcNMjYxMTEzMjI1NDI4WhgPMjEyNjEwMjAyMjU0
MjhaMBsxGTAXBgNVBAMMEGNybC5leGFtcGxlLnRlc3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAASzy/B0iO+Z2R6v/tL2xJ0vO5IqxiEQE2vapkWUaH5hk4N87vVa
n9DhC5q4Bb43aGgyoTGsMFttgaV0Kri0hymBozIwMDAuBgNVHR8EJzAlMCOgIaAf
hh1odHRwOi8vY3JsLmV4YW1wbGUudGVzdC9hLmNybDAKBggqhkjOPQQDAgNIADBF
AiBH+tdrqGCD5P7lTn0Z2Hd3+Z6/AfMt1ZWTrw8qB5mEoQIhAOBR+gLojpVkg6FY
XWrXc4TXw3XRyh8nfr/gL4pN/Fmd
-----END CERTIFICATE-----
"""

    private val caIssuersOnly = """
-----BEGIN CERTIFICATE-----
MIIBdzCCAR6gAwIBAgIJALETMCxiLcBdMAoGCCqGSM49BAMCMCExHzAdBgNVBAMM
FmNhaXNzdWVycy5leGFtcGxlLnRlc3QwIBcNMjYxMTEzMjI1NDI4WhgPMjEyNjEw
MjAyMjU0MjhaMCExHzAdBgNVBAMMFmNhaXNzdWVycy5leGFtcGxlLnRlc3QwWTAT
BgcqhkjOPQIBBggqhkjOPQMBBwNCAASzy/B0iO+Z2R6v/tL2xJ0vO5IqxiEQE2va
pkWUaH5hk4N87vVan9DhC5q4Bb43aGgyoTGsMFttgaV0Kri0hymBoz0wOzA5Bggr
BgEFBQcBAQQtMCswKQYIKwYBBQUHMAKGHWh0dHA6Ly9jYS5leGFtcGxlLnRlc3Qv
Y2EuY3J0MAoGCCqGSM49BAMCA0cAMEQCIC92sAWfPiiYx76/vGILoBPh4hj++xxO
tGxyfrk5+DpeAiABBYERxz+w6MwtLsCvZ5yMNUx9jDERlpU0DknoMMpiOQ==
-----END CERTIFICATE-----
"""

    private fun certificate(pem: String): X509Certificate =
        CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(pem.trim().toByteArray())) as X509Certificate

    private fun status(
        reason: CertPathValidatorException.Reason,
        endEntity: String = noRevocationSource,
    ): String {
        val method = Class.forName("org.rustls.platformverifier.CertificateVerifierKt")
            .getDeclaredMethod(
                "revocationFailureStatus",
                CertPathValidatorException.Reason::class.java,
                X509Certificate::class.java
            )
        method.isAccessible = true
        return (method.invoke(null, reason, certificate(endEntity)) as Enum<*>).name
    }

    @Test
    fun undeterminedRevocationStatusSoftFails() {
        assertEquals(
            "Ok",
            status(
                CertPathValidatorException.BasicReason.UNDETERMINED_REVOCATION_STATUS,
                ocspOnly
            )
        )
    }

    @Test
    fun confirmedRevocationRemainsRejected() {
        assertEquals(
            "Revoked",
            status(CertPathValidatorException.BasicReason.REVOKED, ocspOnly)
        )
    }

    @Test
    fun unspecifiedPassesWhenTheCertificateNamesNothingToCheck() {
        assertEquals(
            "Ok",
            status(CertPathValidatorException.BasicReason.UNSPECIFIED, noRevocationSource)
        )
        assertEquals(
            "Ok",
            status(CertPathValidatorException.BasicReason.UNSPECIFIED, caIssuersOnly)
        )
    }

    @Test
    fun unspecifiedIsRefusedWhenTheCertificateNamesAnOcspAddress() {
        assertEquals(
            "UnknownCert",
            status(CertPathValidatorException.BasicReason.UNSPECIFIED, ocspOnly)
        )
    }

    @Test
    fun unspecifiedIsRefusedWhenTheCertificateNamesACrlAddress() {
        assertEquals(
            "UnknownCert",
            status(CertPathValidatorException.BasicReason.UNSPECIFIED, crlOnly)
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
