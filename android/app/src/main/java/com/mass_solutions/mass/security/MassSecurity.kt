package com.mass_solutions.mass.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.net.URI
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Arrays
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object MassKeystoreManager {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "mass_portal_device_ec_p256"
    private const val BIOMETRIC_KEY_ALIAS = "mass_portal_biometric_gate_aes256"

    private fun buildKeySpec(
        attestationChallenge: ByteArray?,
        requireUserAuth: Boolean,
        useStrongBox: Boolean
    ): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)

        if (attestationChallenge != null && attestationChallenge.isNotEmpty() &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.N
        ) {
            builder.setAttestationChallenge(attestationChallenge)
        }
        if (requireUserAuth && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationRequired(true)
            builder.setUserAuthenticationParameters(
                30,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            )
        }
        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        return builder.build()
    }

    @Synchronized
    fun ensureKeyPair(
        attestationChallenge: ByteArray? = null,
        requireUserAuth: Boolean = false,
        forceRegenerate: Boolean = false
    ): KeyStore.PrivateKeyEntry {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!forceRegenerate) {
            val existing = ks.getEntry(KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry
            if (existing != null) return existing
        } else {
            runCatching { ks.deleteEntry(KEY_ALIAS) }
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val tryStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        if (tryStrongBox) {
            try {
                kpg.initialize(buildKeySpec(attestationChallenge, requireUserAuth, useStrongBox = true))
                kpg.generateKeyPair()
                return ks.getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
            } catch (_: StrongBoxUnavailableException) {
                // Device lacks StrongBox HSM; cleanly fall back to hardware TEE
            } catch (_: Throwable) {
                // Retry without StrongBox or auth flags below if device lacks TEE/auth support
            }
        }

        try {
            kpg.initialize(buildKeySpec(attestationChallenge, requireUserAuth, useStrongBox = false))
            kpg.generateKeyPair()
        } catch (_: Throwable) {
            kpg.initialize(buildKeySpec(attestationChallenge, requireUserAuth = false, useStrongBox = false))
            kpg.generateKeyPair()
        }
        return ks.getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
    }

    fun generateAttestedKeyPairForPairing(
        attestationChallenge: String?,
        requireUserAuth: Boolean
    ): Pair<String, List<String>> {
        val chalBytes = attestationChallenge?.takeIf { it.isNotEmpty() }?.toByteArray(Charsets.UTF_8)
        ensureKeyPair(
            attestationChallenge = chalBytes,
            requireUserAuth = requireUserAuth,
            forceRegenerate = true
        )
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val pubPem = getPublicKeyPem()
        val chainPems = ks.getCertificateChain(KEY_ALIAS)?.map { cert ->
            val b64 = Base64.getEncoder().encodeToString(cert.encoded).chunked(64).joinToString("\n")
            "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----"
        } ?: emptyList()
        return pubPem to chainPems
    }

    fun getPublicKeyPem(): String {
        val entry = ensureKeyPair()
        val encoded = Base64.getEncoder().encodeToString(entry.certificate.publicKey.encoded)
        val wrapped = encoded.chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$wrapped\n-----END PUBLIC KEY-----"
    }

    private fun sha256Hex(input: String): String =
        sha256HexBytes(input.toByteArray(Charsets.UTF_8))

    private fun sha256HexBytes(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun signCanonicalRequestBase64(
        method: String,
        path: String,
        nonce: String,
        body: String
    ): String {
        val entry = ensureKeyPair()
        val privateKey: PrivateKey = entry.privateKey
        val canonicalMsg = "$method\n$path\n$nonce\n${sha256Hex(body)}"
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey)
            update(canonicalMsg.toByteArray(Charsets.UTF_8))
        }
        return Base64.getEncoder().encodeToString(sig.sign())
    }

    fun signCanonicalBinaryRequestBase64(
        method: String,
        path: String,
        nonce: String,
        bodyBytes: ByteArray
    ): String {
        val entry = ensureKeyPair()
        val privateKey: PrivateKey = entry.privateKey
        val canonicalMsg = "$method\n$path\n$nonce\n${sha256HexBytes(bodyBytes)}"
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey)
            update(canonicalMsg.toByteArray(Charsets.UTF_8))
        }
        return Base64.getEncoder().encodeToString(sig.sign())
    }

    fun signCommandAuthorityBase64(
        nodeId: String,
        command: String,
        nonce: String
    ): String {
        val entry = ensureKeyPair()
        val privateKey: PrivateKey = entry.privateKey
        val canonical = "CMD\n$nodeId\n$command\n$nonce"
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey)
            update(canonical.toByteArray(Charsets.UTF_8))
        }
        return Base64.getEncoder().encodeToString(sig.sign())
    }

    private fun generateBiometricGateKey(): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            BIOMETRIC_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            )
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder.setInvalidatedByBiometricEnrollment(true)
        }
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        keyGen.init(builder.build())
        return keyGen.generateKey()
    }

    @Synchronized
    fun createBiometricGateCipher(): Cipher {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        var key = (ks.getKey(BIOMETRIC_KEY_ALIAS, null) as? SecretKey) ?: generateBiometricGateKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        return try {
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher
        } catch (_: KeyPermanentlyInvalidatedException) {
            runCatching { ks.deleteEntry(BIOMETRIC_KEY_ALIAS) }
            key = generateBiometricGateKey()
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher
        }
    }
}

/**
 * Application-layer End-to-End Encryption (ECDH P-256 + HKDF-SHA256 + AES-256-GCM)
 * Wire-compatible with OpenSSL C++ implementation in crypto.cpp even through TLS-terminating proxies.
 */
object MassE2eCrypto {
    private val secureRng = SecureRandom()

    fun generateEphemeralP256KeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), secureRng)
        return kpg.generateKeyPair()
    }

    fun parsePublicKeyPem(pem: String): PublicKey {
        val clean = pem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace(Regex("\\s+"), "")
        val der = Base64.getDecoder().decode(clean)
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
    }

    fun publicKeyToSpkiB64(pub: PublicKey): String =
        Base64.getEncoder().encodeToString(pub.encoded)

    fun certSha256Fingerprint(certPem: String): String? = runCatching {
        val trimmed = certPem.trim()
        if (trimmed.isEmpty()) return null
        val cert = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(trimmed.toByteArray(Charsets.UTF_8))) as X509Certificate
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        digest.joinToString(":") { "%02X".format(it) }
    }.getOrNull()

    fun verifyBoundE2eKey(
        e2ePubPem: String,
        e2eSigB64: String,
        masterCertPem: String,
        pinnedCaPem: String
    ): Boolean {
        val pubTrim = e2ePubPem.trim()
        val sigTrim = e2eSigB64.trim()
        val leafTrim = masterCertPem.trim()
        val caTrim = pinnedCaPem.trim()
        if (pubTrim.isEmpty() || sigTrim.isEmpty() || leafTrim.isEmpty() || caTrim.isEmpty()) {
            return false
        }
        return runCatching {
            parsePublicKeyPem(pubTrim)
            val cf = CertificateFactory.getInstance("X.509")
            val caCert = cf.generateCertificate(
                ByteArrayInputStream(caTrim.toByteArray(Charsets.UTF_8))
            ) as X509Certificate
            val masterCert = cf.generateCertificate(
                ByteArrayInputStream(leafTrim.toByteArray(Charsets.UTF_8))
            ) as X509Certificate

            masterCert.checkValidity()
            masterCert.verify(caCert.publicKey)

            val dn = masterCert.subjectX500Principal.name
            val cnMatch = Regex("(?:^|,)\\s*CN=([^,]+)", RegexOption.IGNORE_CASE).find(dn)
            val cn = cnMatch?.groupValues?.getOrNull(1)?.trim() ?: ""
            if (!cn.equals("mass-master", ignoreCase = false)) {
                return false
            }

            val sigAlg = if (masterCert.publicKey.algorithm.equals("RSA", ignoreCase = true)) {
                "SHA256withRSA"
            } else {
                "SHA256withECDSA"
            }
            val canonical = ("MASS-E2E-KEY-V1\n$e2ePubPem").toByteArray(Charsets.UTF_8)
            val sigBytes = Base64.getDecoder().decode(sigTrim)
            val verifier = Signature.getInstance(sigAlg).apply {
                initVerify(masterCert.publicKey)
                update(canonical)
            }
            verifier.verify(sigBytes)
        }.getOrDefault(false)
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val effectiveKey = if (key.isEmpty()) ByteArray(1) else key
        mac.init(SecretKeySpec(effectiveKey, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun deriveAes256Key(
        ownPriv: PrivateKey,
        peerPub: PublicKey,
        aad: String,
        salt: String
    ): ByteArray {
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(ownPriv)
        ka.doPhase(peerPub, true)
        val shared = ka.generateSecret()
        var prk: ByteArray? = null
        try {
            val saltBytes = if (salt.isEmpty()) ByteArray(32) else salt.toByteArray(Charsets.UTF_8)
            prk = hmacSha256(saltBytes, shared)
            val infoBytes = ("MASS-E2E-v1|$aad").toByteArray(Charsets.UTF_8)
            val expandInput = ByteBuffer.allocate(infoBytes.size + 1).put(infoBytes).put(0x01.toByte()).array()
            return hmacSha256(prk, expandInput)
        } finally {
            Arrays.fill(shared, 0.toByte())
            prk?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    fun encryptEnvelope(
        serverPubPem: String,
        plaintext: ByteArray,
        aad: String,
        salt: String = ""
    ): Pair<String, KeyPair> {
        val serverPub = parsePublicKeyPem(serverPubPem)
        val eph = generateEphemeralP256KeyPair()
        val aesKey = deriveAes256Key(eph.private, serverPub, aad, salt)
        try {
            val iv = ByteArray(12).also { secureRng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, iv))
            if (aad.isNotEmpty()) {
                cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
            }
            val ctAndTag = cipher.doFinal(plaintext)
            val env = JsonObject().apply {
                addProperty("v", 1)
                addProperty("alg", "ECDH-P256-HKDF-SHA256-AES256GCM")
                addProperty("epk_b64", publicKeyToSpkiB64(eph.public))
                addProperty("iv_b64", Base64.getEncoder().encodeToString(iv))
                addProperty("ct_b64", Base64.getEncoder().encodeToString(ctAndTag))
            }
            return env.toString() to eph
        } finally {
            Arrays.fill(aesKey, 0.toByte())
        }
    }

    fun decryptEnvelope(
        ownEphemeralPriv: PrivateKey,
        envelopeJson: String,
        aad: String,
        salt: String = ""
    ): ByteArray {
        val obj = JsonParser.parseString(envelopeJson).asJsonObject
        require(obj.get("v")?.asInt == 1) { "Unsupported E2E version" }
        require(obj.get("alg")?.asString == "ECDH-P256-HKDF-SHA256-AES256GCM") { "Unsupported E2E algorithm" }
        val epkB64 = obj.get("epk_b64")?.asString ?: throw IllegalArgumentException("Missing epk_b64")
        val ivB64 = obj.get("iv_b64")?.asString ?: throw IllegalArgumentException("Missing iv_b64")
        val ctB64 = obj.get("ct_b64")?.asString ?: throw IllegalArgumentException("Missing ct_b64")
        val epkDer = Base64.getDecoder().decode(epkB64)
        val iv = Base64.getDecoder().decode(ivB64)
        val ctAndTag = Base64.getDecoder().decode(ctB64)
        require(iv.size == 12 && ctAndTag.size >= 16) { "Malformed E2E payload" }

        val peerPub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(epkDer))
        val aesKey = deriveAes256Key(ownEphemeralPriv, peerPub, aad, salt)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, iv))
            if (aad.isNotEmpty()) {
                cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
            }
            return cipher.doFinal(ctAndTag)
        } finally {
            Arrays.fill(aesKey, 0.toByte())
        }
    }
}

object SecurityGuard {
    const val MAX_INPUT_LENGTH = 512

    fun normalizeServerAddress(rawInput: String): String {
        var s = rawInput.trim().trimEnd('/')
        if (s.isEmpty()) return ""
        if (s.startsWith("http://", ignoreCase = true)) {
            s = "https://" + s.substring(7)
        } else if (!s.startsWith("https://", ignoreCase = true)) {
            s = "https://$s"
        }
        return try {
            val uri = URI(s)
            val host = uri.host ?: return s
            val isIpOrLocal = host == "localhost" || host.all { it.isDigit() || it == '.' }
            if (uri.port == -1 && isIpOrLocal) "https://$host:6277" else s
        } catch (_: Exception) {
            s
        }
    }

    fun validateHttpsEndpoint(rawUrl: String, isTr: Boolean): String? {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) {
            return if (isTr) "Endpoint adresi boş bırakılamaz." else "Endpoint URL cannot be empty."
        }
        return try {
            val uri = URI(trimmed)
            when {
                !uri.scheme.equals("https", ignoreCase = true) ->
                    if (isTr) "Yalnızca HTTPS protokolü kabul edilir." else "Only HTTPS protocol is permitted."
                uri.host.isNullOrBlank() ->
                    if (isTr) "Geçerli bir sunucu IP veya alan adı girin." else "Enter a valid server host or IP."
                else -> null
            }
        } catch (_: Exception) {
            if (isTr) "Geçersiz URL biçimi." else "Invalid URL format."
        }
    }

    fun normalizeMacAddress(raw: String): String? {
        val hex = raw.trim().replace(Regex("[^0-9A-Fa-f]"), "").uppercase()
        if (hex.length != 12) return null
        if (hex == "000000000000" || hex == "FFFFFFFFFFFF") return null
        return hex.chunked(2).joinToString(":")
    }
}

object PortalPrefs {
    private const val PREF_NAME = "mass_portal_prefs"
    private const val PREF_KEY_ALIAS = "mass_portal_prefs_aes256_gcm"
    private const val ENC_PREFIX = "ksgcm_v1:"
    private const val KEY_ENDPOINT = "api_endpoint"
    private const val KEY_REMOTE_ENDPOINT = "remote_api_endpoint"
    private const val KEY_CA_PEM = "ca_cert_pem"
    private const val KEY_PAIRED = "is_paired"
    private const val KEY_FULL_ACCESS = "full_access"
    private const val KEY_CACHED_NODES = "cached_nodes_json"
    private const val KEY_MASTER_MAC = "master_mac_address"
    private const val KEY_MASTER_HOSTNAME = "master_hostname"
    private const val KEY_MASTER_IP = "master_ip_address"
    private const val KEY_CF_ACCESS_ID = "cf_access_client_id"
    private const val KEY_CF_ACCESS_SECRET = "cf_access_client_secret"

    private fun getOrCreatePrefsKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(PREF_KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            PREF_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun encryptSensitive(plain: String): String {
        if (plain.isEmpty()) return ""
        return runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreatePrefsKey())
            val iv = cipher.iv
            val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
            val combined = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(ct, 0, combined, iv.size, ct.size)
            ENC_PREFIX + Base64.getEncoder().encodeToString(combined)
        }.getOrElse { plain }
    }

    private fun decryptSensitive(stored: String): String {
        if (stored.isEmpty()) return ""
        if (!stored.startsWith(ENC_PREFIX)) return stored // Legacy plaintext migration compatibility
        return runCatching {
            val raw = Base64.getDecoder().decode(stored.removePrefix(ENC_PREFIX))
            if (raw.size <= 12) return ""
            val iv = raw.copyOfRange(0, 12)
            val ct = raw.copyOfRange(12, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreatePrefsKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        }.getOrDefault("")
    }

    fun loadEndpoint(ctx: Context): String =
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getString(KEY_ENDPOINT, "https://192.168.1.109:6277") ?: "https://192.168.1.109:6277"

    fun loadRemoteEndpoint(ctx: Context): String =
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getString(KEY_REMOTE_ENDPOINT, "") ?: ""

    fun loadCaPem(ctx: Context): String =
        decryptSensitive(
            ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
                .getString(KEY_CA_PEM, "") ?: ""
        )

    fun loadPaired(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_PAIRED, false)

    fun loadFullAccess(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_FULL_ACCESS, false)

    fun saveEndpoint(ctx: Context, value: String) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_ENDPOINT, value).apply()
    }

    fun saveRemoteEndpoint(ctx: Context, value: String) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_REMOTE_ENDPOINT, value).apply()
    }

    fun saveCaPem(ctx: Context, value: String) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_CA_PEM, encryptSensitive(value))
            .apply()
    }

    fun savePaired(ctx: Context, paired: Boolean) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_PAIRED, paired).apply()
    }

    fun saveFullAccess(ctx: Context, enabled: Boolean) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_FULL_ACCESS, enabled).apply()
    }

    fun loadCachedNodes(ctx: Context): String =
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getString(KEY_CACHED_NODES, "") ?: ""

    fun saveCachedNodes(ctx: Context, json: String) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_CACHED_NODES, json).apply()
    }

    fun loadMasterMac(ctx: Context): String =
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MASTER_MAC, "") ?: ""

    fun saveMasterMac(ctx: Context, mac: String) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_MASTER_MAC, mac).apply()
    }

    fun loadMasterHostname(ctx: Context): String =
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MASTER_HOSTNAME, "") ?: ""

    fun saveMasterHostname(ctx: Context, hostname: String) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_MASTER_HOSTNAME, hostname).apply()
    }

    fun loadMasterIp(ctx: Context): String =
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MASTER_IP, "") ?: ""

    fun saveMasterIp(ctx: Context, ip: String) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_MASTER_IP, ip).apply()
    }

    fun loadCfAccessClientId(ctx: Context): String =
        decryptSensitive(
            ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
                .getString(KEY_CF_ACCESS_ID, "") ?: ""
        )

    fun loadCfAccessClientSecret(ctx: Context): String =
        decryptSensitive(
            ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
                .getString(KEY_CF_ACCESS_SECRET, "") ?: ""
        )

    fun saveCfAccessCredentials(ctx: Context, clientId: String, clientSecret: String) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_CF_ACCESS_ID, encryptSensitive(clientId.trim()))
            .putString(KEY_CF_ACCESS_SECRET, encryptSensitive(clientSecret.trim()))
            .apply()
    }
}
