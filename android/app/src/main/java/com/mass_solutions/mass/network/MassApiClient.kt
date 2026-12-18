package com.mass_solutions.mass.network

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaCodec
import android.media.MediaFormat
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import android.os.SystemClock
import android.util.Base64
import android.view.Surface
import com.mass_solutions.mass.security.MassE2eCrypto
import com.mass_solutions.mass.security.MassKeystoreManager
import com.mass_solutions.mass.security.SecurityGuard
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

data class ApiResponse(val statusCode: Int, val body: String)
data class PairDeviceResponse(val statusCode: Int, val body: String, val pinnedCaCertPem: String?)
data class LocalWolResult(
    val sent: Boolean,
    val onWifi: Boolean,
    val packetCount: Int,
    val normalizedMac: String
)

data class BandwidthProfile(
    val label: String,
    val bitrateKbps: Int,
    val fps: Int,
    val scaleWidth: Int
)

object DynamicBandWidth {
    // scaleWidth = 0 => sunucu tarafında küçültme yok (doğal 1:1 monitör çözünürlüğü)
    val LAN_MAX = BandwidthProfile("LAN 40M", bitrateKbps = 40000, fps = 60, scaleWidth = 0)

    private val mobileTiers = listOf(
        BandwidthProfile("4G 2.2M", bitrateKbps = 2200,  fps = 30, scaleWidth = 1280),
        BandwidthProfile("4G 4.5M", bitrateKbps = 4500,  fps = 45, scaleWidth = 1920),
        BandwidthProfile("4G 7.5M", bitrateKbps = 7500,  fps = 60, scaleWidth = 1920),
        BandwidthProfile("5G 12M",  bitrateKbps = 12000, fps = 60, scaleWidth = 1920)
    )

    @Volatile
    private var currentMobileTierIndex = 2

    fun currentProfile(isMobileRemote: Boolean, requestedFps: Int): BandwidthProfile {
        if (!isMobileRemote) return LAN_MAX.copy(fps = requestedFps.coerceIn(30, 60))
        val tier = mobileTiers[currentMobileTierIndex.coerceIn(0, mobileTiers.lastIndex)]
        return tier.copy(fps = minOf(tier.fps, requestedFps.coerceIn(30, 60)))
    }

    fun adaptMobile(measuredFps: Int, targetFps: Int, stalled: Boolean): Boolean {
        val prev = currentMobileTierIndex
        if (stalled || (measuredFps in 1 until (targetFps * 0.65).toInt())) {
            currentMobileTierIndex = (currentMobileTierIndex - 1).coerceAtLeast(0)
        } else if (measuredFps >= (targetFps * 0.90).toInt()) {
            currentMobileTierIndex = (currentMobileTierIndex + 1).coerceAtMost(mobileTiers.lastIndex)
        }
        return currentMobileTierIndex != prev
    }
}

private class Tls13SocketFactory(private val delegate: SSLSocketFactory) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
    override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

    private fun patch(socket: Socket): Socket {
        if (socket is SSLSocket) {
            val supported = socket.supportedProtocols.toSet()
            val preferred = listOf("TLSv1.3", "TLSv1.2").filter { it in supported }
            if (preferred.isNotEmpty()) socket.enabledProtocols = preferred.toTypedArray()
        }
        return socket
    }

    override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket =
        patch(delegate.createSocket(s, host, port, autoClose))
    override fun createSocket(host: String, port: Int): Socket = patch(delegate.createSocket(host, port))
    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        patch(delegate.createSocket(host, port, localHost, localPort))
    override fun createSocket(host: InetAddress, port: Int): Socket = patch(delegate.createSocket(host, port))
    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
        patch(delegate.createSocket(address, port, localAddress, localPort))
}

object MassApiClient {
    private data class CachedNonce(val baseUrl: String, val nonce: String, val expiresAtElapsedMs: Long)
    private val noncePool = ConcurrentLinkedQueue<CachedNonce>()
    private val e2ePubKeys = ConcurrentHashMap<String, String>()

    @Volatile var cfAccessClientId: String = ""
    @Volatile var cfAccessClientSecret: String = ""

    private fun applyCfAccessHeaders(conn: HttpsURLConnection) {
        val id = cfAccessClientId.trim()
        val sec = cfAccessClientSecret.trim()
        if (id.isNotEmpty()) conn.setRequestProperty("CF-Access-Client-Id", id)
        if (sec.isNotEmpty()) conn.setRequestProperty("CF-Access-Client-Secret", sec)
    }

    private data class WireResponse(val statusCode: Int, val body: String, val isE2e: Boolean)

    private val sslLock = Any()
    @Volatile private var cachedSslPem: String? = null
    @Volatile private var cachedSslFactory: SSLSocketFactory? = null
    @Volatile private var cachedVerifierPem: String? = null
    @Volatile private var cachedVerifier: HostnameVerifier? = null

    fun clearCachedSecurityState() {
        e2ePubKeys.clear()
        noncePool.clear()
        synchronized(sslLock) {
            cachedSslPem = null
            cachedSslFactory = null
            cachedVerifierPem = null
            cachedVerifier = null
        }
    }

    private fun isPrivateLanHost(host: String?): Boolean {
        val h = host?.trim()?.removePrefix("[")?.removeSuffix("]")?.lowercase(Locale.ROOT) ?: return false
        if (h == "localhost" || h == "127.0.0.1" || h.startsWith("10.") || h.startsWith("192.168.")) return true
        if (h.startsWith("172.")) {
            val second = h.removePrefix("172.").substringBefore('.').toIntOrNull()
            if (second != null && second in 16..31) return true
        }
        if (h.startsWith("100.")) {
            val second = h.removePrefix("100.").substringBefore('.').toIntOrNull()
            if (second != null && second in 64..127) return true
        }
        return false
    }

    private fun parseX509Cert(pem: String): X509Certificate? {
        val trimmed = pem.trim()
        if (trimmed.isEmpty()) return null
        return runCatching {
            CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(trimmed.toByteArray(Charsets.UTF_8))) as? X509Certificate
        }.getOrNull()
    }

    private fun buildHostnameVerifier(caCertPem: String): HostnameVerifier {
        val trimmed = caCertPem.trim()
        cachedVerifier?.let { existing ->
            if (cachedVerifierPem == trimmed) return existing
        }
        synchronized(sslLock) {
            cachedVerifier?.let { existing ->
                if (cachedVerifierPem == trimmed) return existing
            }
            val defaultVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
            val pinnedCa = parseX509Cert(trimmed)
            val verifier = HostnameVerifier { hostname: String?, session: SSLSession? ->
                if (defaultVerifier.verify(hostname, session)) return@HostnameVerifier true
                if (!isPrivateLanHost(hostname) || pinnedCa == null || session == null) return@HostnameVerifier false
                val peerCert = runCatching { session.peerCertificates.firstOrNull() as? X509Certificate }.getOrNull()
                    ?: return@HostnameVerifier false
                val signedByPinnedCa = runCatching {
                    peerCert.verify(pinnedCa.publicKey)
                    true
                }.getOrDefault(false)
                signedByPinnedCa && extractCertCommonName(peerCert).equals("mass-master", ignoreCase = true)
            }
            cachedVerifierPem = trimmed
            cachedVerifier = verifier
            return verifier
        }
    }

    private fun buildSslSocketFactory(caCertPem: String): SSLSocketFactory {
        val trimmed = caCertPem.trim()
        cachedSslFactory?.let { existing ->
            if (cachedSslPem == trimmed) return existing
        }
        synchronized(sslLock) {
            cachedSslFactory?.let { existing ->
                if (cachedSslPem == trimmed) return existing
            }
            val defaultTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(null as KeyStore?)
            }
            val trustManagers: Array<TrustManager> = if (trimmed.isNotEmpty()) {
                val systemTm = defaultTmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
                val cf = CertificateFactory.getInstance("X.509")
                val pinnedCert = cf.generateCertificate(ByteArrayInputStream(trimmed.toByteArray(Charsets.UTF_8)))
                val combinedKs = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                    load(null, null)
                    systemTm?.acceptedIssuers?.forEachIndexed { idx, issuer ->
                        setCertificateEntry("sys_ca_$idx", issuer)
                    }
                    setCertificateEntry("mass_ca", pinnedCert)
                }
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                    init(combinedKs)
                }.trustManagers
            } else {
                defaultTmf.trustManagers
            }
            val sslCtx = SSLContext.getInstance("TLS").apply {
                init(null, trustManagers, SecureRandom())
            }
            val factory = Tls13SocketFactory(sslCtx.socketFactory)
            cachedSslPem = trimmed
            cachedSslFactory = factory
            return factory
        }
    }

    private fun isValidRemoteHost(url: String): Boolean {
        val u = url.trim()
        if (u.isEmpty()) return false
        val host = runCatching { java.net.URI(u).host.orEmpty() }.getOrDefault("")
        if (host.isBlank() || host.contains('+') || host.contains('=')) return false
        return host.contains('.') || host.equals("localhost", ignoreCase = true) || host.contains(':')
    }

    suspend fun quickProbe(baseUrl: String, caCertPem: String, timeoutMs: Int = 2000): Boolean =
        withContext(Dispatchers.IO) {
            val trimmed = baseUrl.trim()
            if (!isValidRemoteHost(trimmed)) return@withContext false
            runCatching {
                val cleanBase = SecurityGuard.normalizeServerAddress(trimmed).trimEnd('/')
                val conn = (URL("$cleanBase/v1/auth/challenge").openConnection() as? HttpsURLConnection)
                    ?: return@withContext false
                try {
                    conn.sslSocketFactory = buildSslSocketFactory(caCertPem)
                    conn.hostnameVerifier = buildHostnameVerifier(caCertPem)
                    conn.requestMethod = "GET"
                    conn.connectTimeout = timeoutMs
                    conn.readTimeout = timeoutMs
                    applyCfAccessHeaders(conn)
                    conn.responseCode in 200..299
                } finally {
                    conn.disconnect()
                }
            }.getOrDefault(false)
        }

    private suspend fun requestRaw(
        baseUrl: String,
        path: String,
        method: String,
        caCertPem: String,
        jsonBody: String? = null,
        headers: Map<String, String> = emptyMap()
    ): WireResponse = withContext(Dispatchers.IO) {
        val cleanBase = SecurityGuard.normalizeServerAddress(baseUrl).trimEnd('/')
        val conn = (URL("$cleanBase$path").openConnection() as? HttpsURLConnection)
            ?: throw IllegalStateException("Yalnızca HTTPS bağlantıları desteklenir.")
        try {
            conn.sslSocketFactory = buildSslSocketFactory(caCertPem)
            conn.hostnameVerifier = buildHostnameVerifier(caCertPem)
            conn.requestMethod = method
            conn.connectTimeout = 12_000
            val isLongSsa = path.startsWith("/v1/ssa/query") || path.startsWith("/v1/ssa/approve") || path.startsWith("/v1/ssa/stream")
            val forceClose = isLongSsa || path.startsWith("/v1/files/")
            conn.readTimeout = if (isLongSsa) 900_000 else if (path.startsWith("/v1/files/")) 120_000 else 25_000
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("Connection", if (forceClose) "close" else "keep-alive")
            applyCfAccessHeaders(conn)
            headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }

            if (jsonBody != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
            }
            val code = conn.responseCode
            val isE2eResp = conn.getHeaderField("X-MASS-E2E").equals("v1", ignoreCase = true)
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            if (code !in 200..299) conn.disconnect()
            WireResponse(code, text, isE2eResp)
        } catch (e: Exception) {
            conn.disconnect()
            throw e
        }
    }

    suspend fun request(
        baseUrl: String,
        path: String,
        method: String,
        caCertPem: String,
        jsonBody: String? = null,
        headers: Map<String, String> = emptyMap()
    ): ApiResponse {
        val w = requestRaw(baseUrl, path, method, caCertPem, jsonBody, headers)
        return ApiResponse(w.statusCode, w.body)
    }

    suspend fun pairDeviceWithTofu(
        baseUrl: String,
        caCertPem: String,
        jsonBody: String,
        expectedCaFingerprintSha256: String = ""
    ): PairDeviceResponse = withContext(Dispatchers.IO) {
        val cleanBase = SecurityGuard.normalizeServerAddress(baseUrl).trimEnd('/')
        val trimmedCa = caCertPem.trim()
        if (trimmedCa.isNotEmpty()) {
            val res = try {
                request(baseUrl, "/v1/device/pair", "POST", trimmedCa, jsonBody)
            } catch (e: Exception) {
                if (e is javax.net.ssl.SSLException || e is CertificateException) {
                    val fpShort = MassE2eCrypto.certSha256Fingerprint(trimmedCa)?.take(23) ?: "invalid-pem"
                    throw IOException(
                        "Kayıtlı CA ($fpShort…) sunucuyla uyuşmuyor [$cleanBase]. Ayarlar'dan 'CA'yı Temizle'ye basıp tekrar eşleştirin. (${e.message})",
                        e
                    )
                }
                throw e
            }
            if (res.statusCode in 200..299) {
                runCatching { JSONObject(res.body) }.getOrNull()?.let { obj ->
                    verifyAndCacheBoundE2eKey(baseUrl, trimmedCa, obj)
                }
            }
            return@withContext PairDeviceResponse(res.statusCode, res.body, trimmedCa)
        }

        val targetUrl = URL("$cleanBase/v1/device/pair")
        val lanAllowed = isPrivateLanHost(targetUrl.host)

        val defaultTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }
        val systemTm = defaultTmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        var systemTrusted = !lanAllowed
        var capturedLeafCert: X509Certificate? = null

        val defaultVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
        val pairingTrustManagers: Array<TrustManager> = if (!lanAllowed) {
            defaultTmf.trustManagers
        } else {
            val tofuPairingTm = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    throw CertificateException("Client certificate verification is not supported on Android client")
                }

                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    if (systemTm != null) {
                        try {
                            systemTm.checkServerTrusted(chain, authType)
                            systemTrusted = true
                            return
                        } catch (_: CertificateException) {
                            // Private LAN TOFU path continues below after leaf checks
                        }
                    }
                    val leaf = chain?.firstOrNull()
                        ?: throw CertificateException("Empty server certificate chain during LAN pairing")
                    leaf.checkValidity()
                    val cn = extractCertCommonName(leaf)
                    if (!cn.equals("mass-master", ignoreCase = true)) {
                        throw CertificateException("Unexpected LAN server certificate CN during pairing")
                    }
                    capturedLeafCert = leaf
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> =
                    systemTm?.acceptedIssuers ?: emptyArray()
            }
            arrayOf(tofuPairingTm)
        }

        val tofuVerifier = if (!lanAllowed) {
            defaultVerifier
        } else {
            HostnameVerifier { hostname: String?, session: SSLSession? ->
                if (defaultVerifier.verify(hostname, session)) return@HostnameVerifier true
                if (!isPrivateLanHost(hostname) || session == null) return@HostnameVerifier false
                val peerCert = runCatching { session.peerCertificates.firstOrNull() as? X509Certificate }.getOrNull()
                    ?: return@HostnameVerifier false
                extractCertCommonName(peerCert).equals("mass-master", ignoreCase = true)
            }
        }

        val sslCtx = SSLContext.getInstance("TLS").apply {
            init(null, pairingTrustManagers, SecureRandom())
        }
        val conn = (targetUrl.openConnection() as? HttpsURLConnection)
            ?: throw IllegalStateException("Yalnızca HTTPS bağlantıları desteklenir.")
        try {
            conn.sslSocketFactory = Tls13SocketFactory(sslCtx.socketFactory)
            conn.hostnameVerifier = tofuVerifier
            conn.requestMethod = "POST"
            conn.connectTimeout = 8_000
            conn.readTimeout = 15_000
            conn.doOutput = true
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("Connection", "close")
            applyCfAccessHeaders(conn)
            try {
                conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
            } catch (e: Exception) {
                if (!lanAllowed && (e is javax.net.ssl.SSLException || e is CertificateException)) {
                    throw IOException(
                        "[$cleanBase] özel LAN IP'si olmadığı için sistem CA doğrulaması kullanıldı ve başarısız oldu (${e.message})",
                        e
                    )
                }
                throw e
            }

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            if (code !in 200..299) {
                return@withContext PairDeviceResponse(code, text, null)
            }

            val respObj = runCatching { JSONObject(text) }.getOrNull()
            val returnedCaPem = respObj?.optString("ca_cert_pem", "")?.trim() ?: ""
            if (!systemTrusted) {
                val caCert = parseX509Cert(returnedCaPem)
                    ?: throw CertificateException("Eşleştirme yanıtında geçerli CA sertifikası bulunamadı")
                val leafCert = capturedLeafCert
                    ?: throw CertificateException("Sunucu sertifikası doğrulanamadı")
                leafCert.verify(caCert.publicKey)
            }
            val expectedFp = expectedCaFingerprintSha256.trim().uppercase(Locale.ROOT)
            if (expectedFp.isNotEmpty()) {
                val gotFp = MassE2eCrypto.certSha256Fingerprint(returnedCaPem)?.uppercase(Locale.ROOT) ?: ""
                if (gotFp != expectedFp) {
                    throw SecurityException("Master CA SHA-256 fingerprint mismatch during pairing")
                }
            }
            if (respObj != null && returnedCaPem.isNotEmpty()) {
                verifyAndCacheBoundE2eKey(baseUrl, returnedCaPem, respObj)
            }
            return@withContext PairDeviceResponse(code, text, returnedCaPem.ifBlank { null })
        } finally {
            conn.disconnect()
        }
    }

    private fun nonceKey(baseUrl: String): String =
        SecurityGuard.normalizeServerAddress(baseUrl).trimEnd('/')

    suspend fun fetchAttestationChallenge(baseUrl: String, caCertPem: String): String? =
        withContext(Dispatchers.IO) {
            runCatching {
                val res = request(baseUrl, "/v1/device/attestation-challenge", "GET", caCertPem)
                if (res.statusCode in 200..299) {
                    JSONObject(res.body).optString("attestation_nonce", "").takeIf { it.isNotBlank() }
                } else null
            }.getOrNull()
        }

    private fun extractCertCommonName(cert: X509Certificate): String {
        val dn = cert.subjectX500Principal.name
        return dn.split(",")
            .map { it.trim() }
            .firstOrNull { it.startsWith("CN=", ignoreCase = true) }
            ?.substringAfter("=")
            ?.trim()
            ?: ""
    }

    private fun verifyAndCacheBoundE2eKey(baseUrl: String, caCertPem: String, obj: JSONObject) {
        val e2ePub = obj.optString("e2e_public_key_pem", "")
        if (e2ePub.isBlank()) return
        val trimmedCa = caCertPem.trim()
        if (trimmedCa.isEmpty()) {
            throw SecurityException("Pinned Master CA certificate is required before trusting E2E public key")
        }
        val sigB64 = obj.optString("e2e_key_signature_b64", "")
        val masterCertPem = obj.optString("e2e_cert_pem", "")
        val verified = MassE2eCrypto.verifyBoundE2eKey(
            e2ePubPem = e2ePub,
            e2eSigB64 = sigB64,
            masterCertPem = masterCertPem,
            pinnedCaPem = trimmedCa
        )
        if (!verified) {
            throw SecurityException(
                "Master E2E public key failed cryptographic binding check against pinned CA certificate"
            )
        }
        e2ePubKeys[nonceKey(baseUrl)] = e2ePub.trim()
    }

    private suspend fun fetchFreshNonce(baseUrl: String, caCertPem: String): Pair<String?, ApiResponse?> {
        val challengeRes = request(baseUrl, "/v1/auth/challenge", "GET", caCertPem)
        if (challengeRes.statusCode !in 200..299) return null to challengeRes
        val obj = JSONObject(challengeRes.body)
        verifyAndCacheBoundE2eKey(baseUrl, caCertPem, obj)
        return obj.optString("nonce", "") to null
    }

    private val refillInFlight = java.util.concurrent.atomic.AtomicBoolean(false)

    suspend fun prefetchNonces(baseUrl: String, caCertPem: String, targetCount: Int = 6) {
        if (!refillInFlight.compareAndSet(false, true)) return
        try {
            val key = nonceKey(baseUrl)
            val now = SystemClock.elapsedRealtime()
            val retained = mutableListOf<CachedNonce>()
            while (true) {
                val item = noncePool.poll() ?: break
                if (item.baseUrl == key && item.expiresAtElapsedMs > now) {
                    retained.add(item)
                }
            }
            retained.forEach { noncePool.offer(it) }
            val needed = (targetCount - retained.size).coerceAtLeast(0)
            repeat(needed) {
                runCatching {
                    val (n, _) = fetchFreshNonce(baseUrl, caCertPem)
                    if (!n.isNullOrEmpty()) {
                        noncePool.offer(CachedNonce(key, n, SystemClock.elapsedRealtime() + 24_000L))
                    }
                }
            }
        } finally {
            refillInFlight.set(false)
        }
    }

    fun countValidNonces(baseUrl: String): Int {
        val key = nonceKey(baseUrl)
        val now = SystemClock.elapsedRealtime()
        return noncePool.count { it.baseUrl == key && it.expiresAtElapsedMs > now }
    }

    private suspend fun acquireNonce(baseUrl: String, caCertPem: String): Pair<String?, ApiResponse?> {
        val key = nonceKey(baseUrl)
        val now = SystemClock.elapsedRealtime()
        while (true) {
            val item = noncePool.poll() ?: break
            if (item.baseUrl == key && item.expiresAtElapsedMs > now) return item.nonce to null
        }
        return fetchFreshNonce(baseUrl, caCertPem)
    }

    suspend fun signedRequest(
        baseUrl: String,
        path: String,
        method: String,
        caCertPem: String,
        jsonBody: String? = null,
        cmdSigner: ((String) -> String)? = null
    ): ApiResponse {
        val key = nonceKey(baseUrl)
        val upperMethod = method.uppercase(Locale.ROOT)
        val cleanPath = path.substringBefore("?")

        suspend fun executeAttempt(forceFreshNonce: Boolean): ApiResponse {
            if (forceFreshNonce) noncePool.clear()
            val (fetchedNonce, errRes) = if (forceFreshNonce) {
                fetchFreshNonce(baseUrl, caCertPem)
            } else {
                acquireNonce(baseUrl, caCertPem)
            }
            if (errRes != null) return errRes
            val nonce = fetchedNonce ?: ""
            if (nonce.isEmpty()) return ApiResponse(500, """{"error":"Challenge yanıtında nonce bulunamadı"}""")

            val plainBody = if (jsonBody != null && cmdSigner != null) {
                runCatching {
                    JSONObject(jsonBody).apply { put("cmd_sig_b64", cmdSigner(nonce)) }.toString()
                }.getOrDefault(jsonBody)
            } else {
                jsonBody
            }

            var ephKeyPair: java.security.KeyPair? = null
            val hdrs = mutableMapOf<String, String>()
            var serverE2ePub = e2ePubKeys[key]
            if (serverE2ePub.isNullOrBlank()) {
                fetchFreshNonce(baseUrl, caCertPem)
                serverE2ePub = e2ePubKeys[key]
            }
            if (serverE2ePub.isNullOrBlank()) {
                throw SecurityException("Verified Master E2E public key is unavailable; refusing plaintext fallback")
            }
            val wireBody = run {
                hdrs["X-MASS-E2E"] = "v1"
                if (plainBody != null) {
                    val aad = "$upperMethod\n$cleanPath\n$nonce"
                    val (envJson, kp) = MassE2eCrypto.encryptEnvelope(
                        serverE2ePub,
                        plainBody.toByteArray(Charsets.UTF_8),
                        aad,
                        nonce
                    )
                    ephKeyPair = kp
                    envJson
                } else {
                    val kp = MassE2eCrypto.generateEphemeralP256KeyPair()
                    ephKeyPair = kp
                    hdrs["X-MASS-E2E-Client-Pub"] = MassE2eCrypto.publicKeyToSpkiB64(kp.public)
                    null
                }
            }

            val sig = MassKeystoreManager.signCanonicalRequestBase64(
                method = upperMethod,
                path = path,
                nonce = nonce,
                body = wireBody ?: ""
            )
            hdrs["X-MASS-Nonce"] = nonce
            hdrs["X-MASS-Signature"] = sig

            val wireRes = requestRaw(
                baseUrl = baseUrl,
                path = path,
                method = method,
                caCertPem = caCertPem,
                jsonBody = wireBody,
                headers = hdrs
            )
            val respBody = if (wireRes.isE2e && ephKeyPair != null && wireRes.body.isNotBlank()) {
                val plain = MassE2eCrypto.decryptEnvelope(
                    ephKeyPair.private,
                    wireRes.body,
                    "RESP\n$cleanPath\n$nonce",
                    nonce
                )
                plain.toString(Charsets.UTF_8)
            } else if (ephKeyPair != null && wireRes.statusCode in 200..299 && wireRes.body.isNotBlank()) {
                throw SecurityException("E2E encrypted response required but server returned plaintext (downgrade blocked)")
            } else {
                wireRes.body
            }
            return ApiResponse(wireRes.statusCode, respBody)
        }

        val firstRes = try {
            executeAttempt(forceFreshNonce = false)
        } catch (e: IOException) {
            // Retry once on transient keep-alive EOF / tunnel reset with a fresh nonce
            delay(250L)
            executeAttempt(forceFreshNonce = true)
        }
        if (firstRes.statusCode == 401 &&
            firstRes.body.contains("nonce", ignoreCase = true)
        ) {
            return executeAttempt(forceFreshNonce = true)
        }
        return firstRes
    }

    suspend fun signedBinaryUpload(
        baseUrl: String,
        path: String,
        caCertPem: String,
        bodyBytes: ByteArray,
        extraHeaders: Map<String, String>
    ): ApiResponse = withContext(Dispatchers.IO) {
        suspend fun executeAttempt(forceFreshNonce: Boolean): ApiResponse {
            currentCoroutineContext().ensureActive()
            if (forceFreshNonce) noncePool.clear()
            val (fetchedNonce, errRes) = if (forceFreshNonce) {
                fetchFreshNonce(baseUrl, caCertPem)
            } else {
                acquireNonce(baseUrl, caCertPem)
            }
            if (errRes != null) return errRes
            val nonce = fetchedNonce ?: ""
            if (nonce.isEmpty()) return ApiResponse(500, """{"error":"Nonce not found"}""")

            val signedTarget = if (extraHeaders.containsKey("X-MASS-Node-Id") || extraHeaders.containsKey("X-MASS-Path-B64")) {
                "$path\n" +
                    "${extraHeaders["X-MASS-Node-Id"].orEmpty()}|" +
                    "${extraHeaders["X-MASS-Path-B64"].orEmpty()}|" +
                    "${extraHeaders["X-MASS-Offset"].orEmpty()}|" +
                    "${extraHeaders["X-MASS-Truncate"].orEmpty()}|" +
                    "${extraHeaders["X-MASS-Finalize"].orEmpty()}|" +
                    "${extraHeaders["X-MASS-Expected-SHA256"].orEmpty()}"
            } else {
                path
            }
            val sig = MassKeystoreManager.signCanonicalBinaryRequestBase64(
                method = "POST",
                path = signedTarget,
                nonce = nonce,
                bodyBytes = bodyBytes
            )

            val cleanBase = SecurityGuard.normalizeServerAddress(baseUrl).trimEnd('/')
            val conn = (URL("$cleanBase$path").openConnection() as? HttpsURLConnection)
                ?: throw IllegalStateException("Yalnızca HTTPS bağlantıları desteklenir.")
            val cancelReg = currentCoroutineContext()[Job]?.invokeOnCompletion { runCatching { conn.disconnect() } }
            try {
                conn.sslSocketFactory = buildSslSocketFactory(caCertPem)
                conn.hostnameVerifier = buildHostnameVerifier(caCertPem)
                conn.requestMethod = "POST"
                conn.connectTimeout = 10_000
                conn.readTimeout = 120_000
                conn.doOutput = true
                conn.setFixedLengthStreamingMode(bodyBytes.size)
                conn.setRequestProperty("Accept", "application/json")
                conn.setRequestProperty("Content-Type", "application/octet-stream")
                conn.setRequestProperty("Connection", "close")
                conn.setRequestProperty("X-MASS-Nonce", nonce)
                conn.setRequestProperty("X-MASS-Signature", sig)
                applyCfAccessHeaders(conn)
                extraHeaders.forEach { (k, v) -> conn.setRequestProperty(k, v) }
                conn.outputStream.use { it.write(bodyBytes) }
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
                return ApiResponse(code, text)
            } finally {
                cancelReg?.dispose()
                conn.disconnect()
            }
        }

        val firstRes = executeAttempt(forceFreshNonce = false)
        if (firstRes.statusCode == 401 && firstRes.body.contains("nonce", ignoreCase = true)) {
            return@withContext executeAttempt(forceFreshNonce = true)
        }
        firstRes
    }

    suspend fun downloadToStream(
        baseUrl: String,
        nodeId: String,
        remotePath: String,
        totalSizeHint: Long,
        caCertPem: String,
        outStream: OutputStream,
        onProgress: (Long, Long) -> Unit,
        resumeOffset: Long = 0L,
        sharedDigest: MessageDigest? = null
    ): Pair<Long, String> = withContext(Dispatchers.IO) {
        val pathOnly = "/v1/files/download"
        val encNode = URLEncoder.encode(nodeId, "UTF-8")
        val pathB64 = Base64.encodeToString(remotePath.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
        val encPathB64 = URLEncoder.encode(pathB64, "UTF-8")
        val fullPath = if (resumeOffset > 0L) {
            "$pathOnly?node_id=$encNode&path_b64=$encPathB64&offset=$resumeOffset"
        } else {
            "$pathOnly?node_id=$encNode&path_b64=$encPathB64"
        }
        val cleanBase = SecurityGuard.normalizeServerAddress(baseUrl).trimEnd('/')

        suspend fun openOnce(forceFreshNonce: Boolean): Pair<HttpsURLConnection, Int> {
            if (forceFreshNonce) noncePool.clear()
            val (fetchedNonce, errRes) = if (forceFreshNonce) {
                fetchFreshNonce(baseUrl, caCertPem)
            } else {
                acquireNonce(baseUrl, caCertPem)
            }
            if (errRes != null || fetchedNonce.isNullOrEmpty()) {
                throw IllegalStateException("Challenge HTTP ${errRes?.statusCode ?: 500}")
            }
            val sig = MassKeystoreManager.signCanonicalRequestBase64("GET", fullPath, fetchedNonce, "")
            val conn = (URL("$cleanBase$fullPath").openConnection() as? HttpsURLConnection)
                ?: throw IllegalStateException("Yalnızca HTTPS desteklenir.")
            conn.sslSocketFactory = buildSslSocketFactory(caCertPem)
            conn.hostnameVerifier = buildHostnameVerifier(caCertPem)
            conn.requestMethod = "GET"
            conn.connectTimeout = 10_000
            conn.readTimeout = 300_000
            conn.setRequestProperty("Accept", "application/octet-stream")
            conn.setRequestProperty("Connection", "close")
            conn.setRequestProperty("X-MASS-Nonce", fetchedNonce)
            conn.setRequestProperty("X-MASS-Signature", sig)
            applyCfAccessHeaders(conn)
            val code = conn.responseCode
            return conn to code
        }

        var pair = openOnce(forceFreshNonce = false)
        var conn = pair.first
        var code = pair.second
        if (code == 401) {
            val errBody = runCatching { conn.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: "" }.getOrDefault("")
            conn.disconnect()
            if (errBody.contains("nonce", ignoreCase = true)) {
                pair = openOnce(forceFreshNonce = true)
                conn = pair.first
                code = pair.second
            } else {
                throw IllegalStateException("Download HTTP 401: $errBody")
            }
        }

        val cancelReg = currentCoroutineContext()[Job]?.invokeOnCompletion { runCatching { conn.disconnect() } }
        try {
            if (code !in 200..299) {
                val errBody = runCatching { conn.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: "" }.getOrDefault("")
                throw IllegalStateException("Download HTTP $code: $errBody")
            }

            val hdrTotal = conn.getHeaderField("X-MASS-File-Size")?.toLongOrNull() ?: totalSizeHint
            val expectedContentLen = conn.contentLengthLong
            val digest = sharedDigest ?: MessageDigest.getInstance("SHA-256")
            var totalRead = resumeOffset
            var receivedThisAttempt = 0L
            val buf = ByteArray(65536)
            conn.inputStream.use { input ->
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    outStream.write(buf, 0, n)
                    digest.update(buf, 0, n)
                    totalRead += n
                    receivedThisAttempt += n
                    onProgress(totalRead, hdrTotal.coerceAtLeast(totalRead))
                }
            }
            outStream.flush()
            currentCoroutineContext().ensureActive()
            if (expectedContentLen >= 0L && receivedThisAttempt < expectedContentLen) {
                throw IOException("İndirme yarıda kesildi ($receivedThisAttempt/$expectedContentLen bayt)")
            }
            if (hdrTotal > 0L && totalRead < hdrTotal) {
                throw IOException("Dosya eksik indirildi ($totalRead/$hdrTotal bayt)")
            }
            val shaHex = if (sharedDigest == null) {
                digest.digest().joinToString("") { "%02x".format(it) }
            } else ""
            return@withContext totalRead to shaHex
        } finally {
            cancelReg?.dispose()
            conn.disconnect()
        }
    }

    suspend fun streamSsaQuery(
        baseUrl: String,
        caCertPem: String,
        jsonBody: String,
        onDelta: (thinkingDelta: String, responseDelta: String) -> Unit,
        onPhase: (phase: String) -> Unit,
        onDone: (statusCode: Int, jsonBody: String) -> Unit
    ) = withContext(Dispatchers.IO) {
        suspend fun openAndStream(forceFreshNonce: Boolean): Boolean {
            if (forceFreshNonce) noncePool.clear()
            val (fetchedNonce, errRes) = if (forceFreshNonce) {
                val challengeRes = request(baseUrl, "/v1/auth/challenge", "GET", caCertPem)
                if (challengeRes.statusCode !in 200..299) null to challengeRes
                else JSONObject(challengeRes.body).optString("nonce", "") to null
            } else {
                acquireNonce(baseUrl, caCertPem)
            }
            if (errRes != null || fetchedNonce.isNullOrEmpty()) {
                onDone(errRes?.statusCode ?: 500, errRes?.body ?: """{"error":"Challenge error"}""")
                return true
            }
            val pathOnly = "/v1/ssa/stream"
            val sig = MassKeystoreManager.signCanonicalRequestBase64("POST", pathOnly, fetchedNonce, jsonBody)
            val cleanBase = SecurityGuard.normalizeServerAddress(baseUrl).trimEnd('/')
            val conn = (URL("$cleanBase$pathOnly").openConnection() as? HttpsURLConnection)
                ?: throw IllegalStateException("Yalnızca HTTPS desteklenir.")
            try {
                conn.sslSocketFactory = buildSslSocketFactory(caCertPem)
                conn.hostnameVerifier = buildHostnameVerifier(caCertPem)
                conn.requestMethod = "POST"
                conn.connectTimeout = 8_000
                conn.readTimeout = 900_000
                conn.doOutput = true
                conn.setRequestProperty("Accept", "text/event-stream")
                conn.setRequestProperty("Content-Type", "application/json")
                conn.setRequestProperty("Connection", "close")
                conn.setRequestProperty("X-MASS-Nonce", fetchedNonce)
                conn.setRequestProperty("X-MASS-Signature", sig)
                conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }

                val code = conn.responseCode
                if (code !in 200..299) {
                    val errText = runCatching { conn.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: "" }.getOrDefault("")
                    if (code == 401 && !forceFreshNonce && errText.contains("nonce", ignoreCase = true)) {
                        return false
                    }
                    onDone(code, errText)
                    return true
                }

                var currentEvent = "message"
                val dataBuf = StringBuilder()
                var deliveredDone = false
                conn.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                    while (currentCoroutineContext().isActive) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) {
                            val payload = dataBuf.toString().trim()
                            dataBuf.setLength(0)
                            if (payload.isNotEmpty()) {
                                when (currentEvent) {
                                    "delta" -> {
                                        val j = JSONObject(payload)
                                        onDelta(j.optString("thinking_delta", ""), j.optString("response_delta", ""))
                                    }
                                    "status" -> {
                                        val j = JSONObject(payload)
                                        onPhase(j.optString("phase", ""))
                                    }
                                    "done" -> {
                                        deliveredDone = true
                                        onDone(200, payload)
                                    }
                                    "error" -> {
                                        deliveredDone = true
                                        onDone(502, payload)
                                    }
                                }
                            }
                            currentEvent = "message"
                        } else if (line.startsWith("event:")) {
                            currentEvent = line.substring(6).trim()
                        } else if (line.startsWith("data:")) {
                            if (dataBuf.isNotEmpty()) dataBuf.append('\n')
                            dataBuf.append(line.substring(5).trimStart())
                        }
                    }
                }
                if (!deliveredDone) {
                    onDone(502, """{"error":"SSE stream closed before completion"}""")
                }
                return true
            } finally {
                conn.disconnect()
            }
        }

        if (!openAndStream(forceFreshNonce = false)) {
            openAndStream(forceFreshNonce = true)
        }
    }

    suspend fun streamDesktopH264(
        baseUrl: String,
        nodeId: String,
        fps: Int,
        bitrateKbps: Int,
        scaleWidth: Int,
        caCertPem: String,
        surface: Surface,
        onFrameRendered: () -> Unit,
        monitorIndex: Int = 0,
        videoWidth: Int = scaleWidth,
        videoHeight: Int = (scaleWidth * 9) / 16
    ) = withContext(Dispatchers.IO) {
        val encodedNode = URLEncoder.encode(nodeId, "UTF-8")
        val pathOnly = "/v1/desktop/h264"
        val fullPath = "$pathOnly?node_id=$encodedNode&fps=$fps&bitrate=$bitrateKbps&scale=$scaleWidth&monitor=$monitorIndex"
        val cleanBase = SecurityGuard.normalizeServerAddress(baseUrl).trimEnd('/')

        suspend fun openOnce(forceFreshNonce: Boolean): Pair<HttpsURLConnection, Int> {
            if (forceFreshNonce) noncePool.clear()
            val (fetchedNonce, errRes) = if (forceFreshNonce) {
                fetchFreshNonce(baseUrl, caCertPem)
            } else {
                acquireNonce(baseUrl, caCertPem)
            }
            if (errRes != null || fetchedNonce.isNullOrEmpty()) {
                throw IllegalStateException("Challenge HTTP ${errRes?.statusCode ?: 500}")
            }
            val sig = MassKeystoreManager.signCanonicalRequestBase64("GET", fullPath, fetchedNonce, "")
            val conn = (URL("$cleanBase$fullPath").openConnection() as? HttpsURLConnection)
                ?: throw IllegalStateException("Yalnızca HTTPS desteklenir.")
            conn.sslSocketFactory = buildSslSocketFactory(caCertPem)
            conn.hostnameVerifier = buildHostnameVerifier(caCertPem)
            conn.requestMethod = "GET"
            conn.connectTimeout = 8_000
            conn.readTimeout = 30_000
            conn.setRequestProperty("Accept", "application/octet-stream")
            conn.setRequestProperty("Connection", "close")
            conn.setRequestProperty("X-MASS-Nonce", fetchedNonce)
            conn.setRequestProperty("X-MASS-Signature", sig)
            return conn to conn.responseCode
        }

        var pair = openOnce(forceFreshNonce = false)
        var conn = pair.first
        var code = pair.second
        if (code == 401) {
            val errBody = runCatching { conn.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: "" }.getOrDefault("")
            conn.disconnect()
            if (errBody.contains("nonce", ignoreCase = true)) {
                pair = openOnce(forceFreshNonce = true)
                conn = pair.first
                code = pair.second
            } else {
                throw IllegalStateException("H264 HTTP 401: $errBody")
            }
        }

        val cancelReg = currentCoroutineContext()[Job]?.invokeOnCompletion { runCatching { conn.disconnect() } }
        var codec: MediaCodec? = null
        try {
            if (code !in 200..299) {
                val errBody = runCatching { conn.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: "" }.getOrDefault("")
                throw IllegalStateException("H264 HTTP $code: $errBody")
            }

            val info = MediaCodec.BufferInfo()
            var cachedSps: ByteArray? = null
            var cachedPps: ByteArray? = null
            var renderedFrames = 0L
            var frameIdx = 0L
            val frameDurationUs = 1_000_000L / fps.coerceIn(15, 60)
            val initW = (if (videoWidth > 0) videoWidth else scaleWidth).let { (it / 2) * 2 }.coerceAtLeast(320)
            val initH = (if (videoHeight > 0) videoHeight else (initW * 9) / 16).let { (it / 2) * 2 }.coerceAtLeast(240)

            fun ensureCodecStarted(): MediaCodec {
                codec?.let { return it }
                val fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, initW, initH)
                fmt.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, 4 * 1024 * 1024)
                fmt.setInteger(MediaFormat.KEY_MAX_WIDTH, 3840)
                fmt.setInteger(MediaFormat.KEY_MAX_HEIGHT, 2160)
                if (Build.VERSION.SDK_INT >= 30) fmt.setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                cachedSps?.let { fmt.setByteBuffer("csd-0", ByteBuffer.wrap(it)) }
                cachedPps?.let { fmt.setByteBuffer("csd-1", ByteBuffer.wrap(it)) }
                val dec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
                dec.configure(fmt, surface, null, 0)
                dec.start()
                codec = dec
                return dec
            }

            val auBuf = ByteArrayOutputStream(262144)
            var auHasVcl = false
            var auHasIdr = false
            var auHasSps = false
            var auHasPps = false

            fun flushAccessUnit() {
                if (!auHasVcl || auBuf.size() == 0) {
                    auBuf.reset()
                    auHasVcl = false
                    auHasIdr = false
                    auHasSps = false
                    auHasPps = false
                    return
                }
                val sps = cachedSps
                val pps = cachedPps
                if (codec == null && (sps == null || pps == null || !auHasIdr)) {
                    auBuf.reset()
                    auHasVcl = false
                    auHasIdr = false
                    auHasSps = false
                    auHasPps = false
                    return
                }
                val dec = ensureCodecStarted()
                val frameBytes = if (auHasIdr && (!auHasSps || !auHasPps) && sps != null && pps != null) {
                    ByteArrayOutputStream(sps.size + pps.size + auBuf.size()).apply {
                        write(sps)
                        write(pps)
                        auBuf.writeTo(this)
                    }.toByteArray()
                } else {
                    auBuf.toByteArray()
                }
                val isKey = auHasIdr
                auBuf.reset()
                auHasVcl = false
                auHasIdr = false
                auHasSps = false
                auHasPps = false

                val ptsUs = frameIdx++ * frameDurationUs
                val flags = if (isKey) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                val inIdx = dec.dequeueInputBuffer(30_000L)
                if (inIdx >= 0) {
                    val buf = dec.getInputBuffer(inIdx)
                    if (buf != null && buf.capacity() >= frameBytes.size) {
                        buf.clear()
                        buf.put(frameBytes)
                        dec.queueInputBuffer(inIdx, 0, frameBytes.size, ptsUs, flags)
                    } else {
                        dec.queueInputBuffer(inIdx, 0, 0, 0L, 0)
                    }
                }
                while (true) {
                    val outIdx = dec.dequeueOutputBuffer(info, 0L)
                    if (outIdx >= 0) {
                        dec.releaseOutputBuffer(outIdx, true)
                        renderedFrames++
                        onFrameRendered()
                    } else if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                        continue
                    } else {
                        break
                    }
                }
            }

            fun feedNal(nalBytes: ByteArray) {
                if (nalBytes.size < 5) return
                val nalType = nalBytes[4].toInt() and 0x1F
                if (nalType == 9) { // AUD marks the start of the next Access Unit
                    flushAccessUnit()
                    auBuf.write(nalBytes)
                    return
                }
                if (nalType == 7) {
                    if (auHasVcl) flushAccessUnit()
                    cachedSps = nalBytes.copyOf()
                    auHasSps = true
                    auBuf.write(nalBytes)
                    return
                }
                if (nalType == 8) {
                    if (auHasVcl) flushAccessUnit()
                    cachedPps = nalBytes.copyOf()
                    auHasPps = true
                    auBuf.write(nalBytes)
                    return
                }
                val isVcl = (nalType == 1 || nalType == 5)
                if (isVcl && auHasVcl && nalBytes.size > 5 && (nalBytes[5].toInt() and 0x80) != 0) {
                    flushAccessUnit()
                }
                if (nalType == 5) auHasIdr = true
                if (isVcl) auHasVcl = true
                auBuf.write(nalBytes)
            }

            conn.inputStream.use { input ->
                val readBuf = ByteArray(65536)
                val nalOut = ByteArrayOutputStream(131072)
                var zeroCount = 0
                var started = false
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val count = input.read(readBuf)
                    if (count <= 0) break
                    for (i in 0 until count) {
                        val b = readBuf[i].toInt() and 0xFF
                        if (b == 0) {
                            zeroCount++
                            if (started) nalOut.write(0)
                        } else if (b == 1 && zeroCount >= 2) {
                            if (started) {
                                val raw = nalOut.toByteArray()
                                val trimLen = (raw.size - zeroCount).coerceAtLeast(0)
                                if (trimLen > 4) feedNal(raw.copyOf(trimLen))
                            }
                            nalOut.reset()
                            nalOut.write(0); nalOut.write(0); nalOut.write(0); nalOut.write(1)
                            started = true
                            zeroCount = 0
                        } else {
                            zeroCount = 0
                            if (started) nalOut.write(b)
                        }
                        if (nalOut.size() > 2 * 1024 * 1024) {
                            nalOut.reset()
                            started = false
                        }
                    }
                }
                if (started && nalOut.size() > 4 && currentCoroutineContext().isActive) {
                    feedNal(nalOut.toByteArray())
                }
                if (auHasVcl && currentCoroutineContext().isActive) {
                    flushAccessUnit()
                }
            }
            if (renderedFrames == 0L && currentCoroutineContext().isActive) {
                throw IllegalStateException("H.264 akışı kare üretmedi")
            }
        } finally {
            cancelReg?.dispose()
            runCatching { codec?.stop() }
            runCatching { codec?.release() }
            conn.disconnect()
        }
    }

    suspend fun streamDesktopMjpeg(
        baseUrl: String,
        nodeId: String,
        fps: Int,
        quality: Int,
        scaleWidth: Int,
        caCertPem: String,
        onFrame: (Bitmap) -> Unit,
        monitorIndex: Int = 0
    ) = withContext(Dispatchers.IO) {
        val encodedNode = URLEncoder.encode(nodeId, "UTF-8")
        val pathOnly = "/v1/desktop/stream"
        val fullPath = "$pathOnly?node_id=$encodedNode&fps=$fps&quality=$quality&scale=$scaleWidth&monitor=$monitorIndex"
        val cleanBase = SecurityGuard.normalizeServerAddress(baseUrl).trimEnd('/')

        suspend fun openOnce(forceFreshNonce: Boolean): Pair<HttpsURLConnection, Int> {
            if (forceFreshNonce) noncePool.clear()
            val (fetchedNonce, errRes) = if (forceFreshNonce) {
                fetchFreshNonce(baseUrl, caCertPem)
            } else {
                acquireNonce(baseUrl, caCertPem)
            }
            if (errRes != null || fetchedNonce.isNullOrEmpty()) {
                throw IllegalStateException("Challenge HTTP ${errRes?.statusCode ?: 500}")
            }
            val sig = MassKeystoreManager.signCanonicalRequestBase64("GET", fullPath, fetchedNonce, "")
            val conn = (URL("$cleanBase$fullPath").openConnection() as? HttpsURLConnection)
                ?: throw IllegalStateException("Yalnızca HTTPS desteklenir.")
            conn.sslSocketFactory = buildSslSocketFactory(caCertPem)
            conn.hostnameVerifier = buildHostnameVerifier(caCertPem)
            conn.requestMethod = "GET"
            conn.connectTimeout = 8_000
            conn.readTimeout = 20_000
            conn.setRequestProperty("Accept", "multipart/x-mixed-replace")
            conn.setRequestProperty("Connection", "close")
            conn.setRequestProperty("X-MASS-Nonce", fetchedNonce)
            conn.setRequestProperty("X-MASS-Signature", sig)
            return conn to conn.responseCode
        }

        var pair = openOnce(forceFreshNonce = false)
        var conn = pair.first
        var code = pair.second
        if (code == 401) {
            val errBody = runCatching { conn.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: "" }.getOrDefault("")
            conn.disconnect()
            if (errBody.contains("nonce", ignoreCase = true)) {
                pair = openOnce(forceFreshNonce = true)
                conn = pair.first
                code = pair.second
            } else {
                throw IllegalStateException("Stream HTTP 401: $errBody")
            }
        }

        val cancelReg = currentCoroutineContext()[Job]?.invokeOnCompletion { runCatching { conn.disconnect() } }
        try {
            if (code !in 200..299) {
                val errBody = runCatching { conn.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: "" }.getOrDefault("")
                throw IllegalStateException("Stream HTTP $code: $errBody")
            }

            val decodeOpts = BitmapFactory.Options().apply { inPreferredConfig = Bitmap.Config.ARGB_8888 }
            val latestJpeg = AtomicReference<ByteArray?>(null)
            var renderedFrames = 0L
            val decoderJob = CoroutineScope(currentCoroutineContext() + Dispatchers.Default).launch {
                while (isActive) {
                    val frameBytes = latestJpeg.getAndSet(null)
                    if (frameBytes != null) {
                        val bmp = BitmapFactory.decodeByteArray(frameBytes, 0, frameBytes.size, decodeOpts)
                        if (bmp != null) {
                            renderedFrames++
                            withContext(Dispatchers.Main.immediate) { onFrame(bmp) }
                        }
                    } else delay(4)
                }
            }
            try {
                conn.inputStream.use { input ->
                    val readBuf = ByteArray(65536)
                    val jpegOut = ByteArrayOutputStream(131072)
                    var inFrame = false
                    var prevByte = -1
                    while (true) {
                        currentCoroutineContext().ensureActive()
                        val count = input.read(readBuf)
                        if (count <= 0) break
                        for (i in 0 until count) {
                            val b = readBuf[i].toInt() and 0xFF
                            if (!inFrame) {
                                if (prevByte == 0xFF && b == 0xD8) {
                                    jpegOut.reset(); jpegOut.write(0xFF); jpegOut.write(0xD8); inFrame = true
                                }
                            } else {
                                jpegOut.write(b)
                                if (prevByte == 0xFF && b == 0xD9) {
                                    latestJpeg.set(jpegOut.toByteArray()); inFrame = false
                                } else if (jpegOut.size() > 4 * 1024 * 1024) {
                                    jpegOut.reset(); inFrame = false
                                }
                            }
                            prevByte = b
                        }
                    }
                }
                delay(20)
                if (renderedFrames == 0L && latestJpeg.get() == null && currentCoroutineContext().isActive) {
                    throw IllegalStateException("MJPEG akışı kare üretmedi")
                }
            } finally {
                decoderJob.cancel()
            }
        } finally {
            cancelReg?.dispose()
            conn.disconnect()
        }
    }

    suspend fun sendLocalWolMagicPacket(
        macAddress: String,
        ipHint: String = "",
        context: Context? = null
    ): LocalWolResult =
        withContext(Dispatchers.IO) {
            val normalized = SecurityGuard.normalizeMacAddress(macAddress)
                ?: return@withContext LocalWolResult(
                    sent = false,
                    onWifi = false,
                    packetCount = 0,
                    normalizedMac = ""
                )
            val hex = normalized.replace(":", "")
            val macBytes = ByteArray(6) { idx ->
                hex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
            }
            val magic = ByteArray(102)
            for (i in 0 until 6) magic[i] = 0xFF.toByte()
            for (rep in 0 until 16) {
                System.arraycopy(macBytes, 0, magic, 6 + rep * 6, 6)
            }

            var wifiNetwork: Network? = null
            var isOnWifi = false
            var multicastLock: WifiManager.MulticastLock? = null
            if (context != null) {
                runCatching {
                    val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                    val active = cm?.activeNetwork
                    val caps = if (active != null) cm.getNetworkCapabilities(active) else null
                    if (caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))) {
                        wifiNetwork = active
                        isOnWifi = true
                    }
                }
                runCatching {
                    val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                    multicastLock = wm?.createMulticastLock("mass_portal_wol")?.apply {
                        setReferenceCounted(false)
                        acquire()
                    }
                }
            }

            val targets = linkedSetOf("255.255.255.255")
            val trimmedIp = ipHint.trim()
            val ipv4Parts = trimmedIp.split('.')
            if (ipv4Parts.size == 4 && ipv4Parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }) {
                targets.add("${ipv4Parts[0]}.${ipv4Parts[1]}.${ipv4Parts[2]}.255")
                targets.add(trimmedIp)
            }

            val localIpv4Bindings = mutableListOf<Pair<Inet4Address, InetAddress?>>()
            runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces()
                while (ifaces != null && ifaces.hasMoreElements()) {
                    val nif = ifaces.nextElement()
                    if (!nif.isUp || nif.isLoopback) continue
                    val nameLower = nif.name.orEmpty().lowercase(Locale.ROOT)
                    if (nameLower.startsWith("rmnet") || nameLower.startsWith("ccmni") ||
                        nameLower.startsWith("pdp") || nameLower.startsWith("tun") ||
                        nameLower.startsWith("ppp") || nameLower.startsWith("dummy")
                    ) {
                        continue
                    }
                    for (ia in nif.interfaceAddresses) {
                        val addr = ia.address as? Inet4Address ?: continue
                        if (addr.isLoopbackAddress || addr.isLinkLocalAddress) continue
                        if (nameLower.startsWith("wlan") || nameLower.startsWith("eth") || nameLower.startsWith("ap")) {
                            isOnWifi = true
                        }
                        val bcast = ia.broadcast
                        if (bcast != null) {
                            bcast.hostAddress?.let { targets.add(it) }
                        }
                        localIpv4Bindings.add(addr to bcast)
                    }
                }
            }

            var packetsSent = 0
            try {
                // 1. Her yerel IPv4 (özellikle wlan0 / eth0) arayüzüne bağlı soketten yönlendirilmiş alt ağ yayını
                for ((localAddr, ifaceBcast) in localIpv4Bindings) {
                    runCatching {
                        DatagramSocket(0, localAddr).use { sock ->
                            sock.broadcast = true
                            val ifaceTargets = linkedSetOf<String>()
                            ifaceBcast?.hostAddress?.let { ifaceTargets.add(it) }
                            ifaceTargets.addAll(targets)
                            repeat(3) { burst ->
                                if (burst > 0) Thread.sleep(20L)
                                for (host in ifaceTargets) {
                                    val dst = runCatching { InetAddress.getByName(host) }.getOrNull() ?: continue
                                    for (port in intArrayOf(9, 7)) {
                                        runCatching {
                                            sock.send(DatagramPacket(magic, magic.size, dst, port))
                                            packetsSent++
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // 2. Aktif Wi-Fi ağına bağlı (veya genel) soket üzerinden yedek 3'lü patlama
                runCatching {
                    DatagramSocket().use { sock ->
                        sock.broadcast = true
                        runCatching { wifiNetwork?.bindSocket(sock) }
                        repeat(3) { burst ->
                            if (burst > 0) Thread.sleep(20L)
                            for (host in targets) {
                                val dst = runCatching { InetAddress.getByName(host) }.getOrNull() ?: continue
                                for (port in intArrayOf(9, 7)) {
                                    runCatching {
                                        sock.send(DatagramPacket(magic, magic.size, dst, port))
                                        packetsSent++
                                    }
                                }
                            }
                        }
                    }
                }
            } finally {
                runCatching {
                    if (multicastLock?.isHeld == true) multicastLock?.release()
                }
            }

            LocalWolResult(
                sent = packetsSent > 0,
                onWifi = isOnWifi,
                packetCount = packetsSent,
                normalizedMac = normalized
            )
        }
}
