package com.mass_solutions.mass

import com.mass_solutions.mass.security.MassE2eCrypto
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class MassE2eCryptoUnitTest {

    private fun pemFromPub(pub: java.security.PublicKey): String {
        val b64 = Base64.getEncoder().encodeToString(pub.encoded).chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$b64\n-----END PUBLIC KEY-----"
    }

    @Test
    fun e2eEnvelopeRoundTripHidesPlaintextAndRejectsTampering() {
        val serverKp = MassE2eCrypto.generateEphemeralP256KeyPair()
        val serverPubPem = pemFromPub(serverKp.public)

        val secretCmd = """{"target_node_id":"node-1","command":"echo s3cr3t","sudo_password":"MyTopPassword99"}"""
        val aad = "POST\n/v1/console/exec\nabcdef123456"
        val salt = "abcdef123456"

        val (wireJson, clientEph) = MassE2eCrypto.encryptEnvelope(
            serverPubPem = serverPubPem,
            plaintext = secretCmd.toByteArray(Charsets.UTF_8),
            aad = aad,
            salt = salt
        )

        // Wire JSON must never reveal plaintext or sudo password
        assertFalse(wireJson.contains("MyTopPassword99"))
        assertFalse(wireJson.contains("echo s3cr3t"))
        assertTrue(wireJson.contains("ECDH-P256-HKDF-SHA256-AES256GCM"))

        // Server decrypts envelope with its private key and same AAD/salt
        val decrypted = MassE2eCrypto.decryptEnvelope(
            ownEphemeralPriv = serverKp.private,
            envelopeJson = wireJson,
            aad = aad,
            salt = salt
        )
        assertEquals(secretCmd, decrypted.toString(Charsets.UTF_8))

        // Server encrypts response to client ephemeral public key
        val clientPubPem = pemFromPub(clientEph.public)
        val respAad = "RESP\n/v1/console/exec\n$salt"
        val (respWire, _) = MassE2eCrypto.encryptEnvelope(
            serverPubPem = clientPubPem,
            plaintext = """{"ok":true,"output":"done"}""".toByteArray(Charsets.UTF_8),
            aad = respAad,
            salt = salt
        )
        val decResp = MassE2eCrypto.decryptEnvelope(clientEph.private, respWire, respAad, salt)
        assertArrayEquals("""{"ok":true,"output":"done"}""".toByteArray(Charsets.UTF_8), decResp)

        // Wrong AAD must fail GCM tag verification
        var failed = false
        try {
            MassE2eCrypto.decryptEnvelope(serverKp.private, wireJson, "GET\n/v1/health\n$salt", salt)
        } catch (_: Exception) {
            failed = true
        }
        assertTrue("Expected GCM authentication failure on mismatched AAD", failed)
    }

    @Test
    fun verifyBoundE2eKeyRejectsMissingOrMalformedCertificatesAndSignatures() {
        val e2eKp = MassE2eCrypto.generateEphemeralP256KeyPair()
        val e2ePubPem = pemFromPub(e2eKp.public)

        assertFalse(MassE2eCrypto.verifyBoundE2eKey(e2ePubPem, "", "", ""))
        assertFalse(MassE2eCrypto.verifyBoundE2eKey(e2ePubPem, "not-valid-b64!!", "bad-cert", "bad-ca"))
        assertEquals(null, MassE2eCrypto.certSha256Fingerprint("not-a-cert"))
    }
}
