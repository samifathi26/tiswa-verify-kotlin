package app.tiswa.verify

import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID

const val TISWA_VERIFY_KOTLIN_VERSION = "0.1.0"

/** RFC 7636 proof key. The verifier stays in the app until your backend exchanges the code. */
data class TiswaPkce(val verifier: String) {
    init {
        require(VERIFIER_REGEX.matches(verifier)) {
            "PKCE verifier must match RFC 7636 (43..128 characters in [A-Za-z0-9._~-])"
        }
    }

    val challenge: String = base64Url(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))

    companion object {
        private val random = SecureRandom()
        internal val VERIFIER_REGEX = Regex("^[A-Za-z0-9._~-]{43,128}$")
        internal val CHALLENGE_REGEX = Regex("^[A-Za-z0-9_-]{43,128}$")

        /** A fresh 43-character verifier from 32 random bytes. */
        fun generate(): TiswaPkce = TiswaPkce(randomToken(32))

        internal fun randomToken(bytes: Int): String = base64Url(ByteArray(bytes).also(random::nextBytes))

        internal fun base64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }
}

/** Your app's setup. Use the publishable key (`tsw_pk_…`), never the secret one. */
data class TiswaVerifyConfig(
    val publishableKey: String,
    val program: String,
    /** Registered in the console: an App Link you own (`https://shop.example.sa/tiswa/app-callback`)
     *  or a custom scheme (`shopexample://tiswa`). */
    val redirectUri: String,
    val apiBase: String = "https://api.tiswa.app/v1",
    val sheetBase: String = "https://verify.tiswa.app",
    /** Optional sheet language override ("en" or "ar"). */
    val lang: String? = null,
    /** Per-request network timeout in milliseconds. Defaults to 3000 ms so checkout never stalls. */
    val timeoutMs: Int = 3_000,
    /** Retries for `start()` on transient 5xx / 429 / network errors (reusing one Idempotency-Key). Default 1. */
    val maxRetries: Int = 1,
    val pollIntervalMs: Long = 2_000,
    /** A check lasts 10 minutes on the server; the SDK gives up a little after that, offline or not. */
    val deadlineMs: Long = 11 * 60_000,
) {
    init {
        val trimmedKey = publishableKey.trim()
        require(trimmedKey.isNotEmpty() && !trimmedKey.startsWith("tsw_sk_")) {
            "publishableKey must be a publishable key (tsw_pk_…), never a secret key (tsw_sk_…)"
        }
        require(program.trim().isNotEmpty()) { "program must not be blank" }
        require(isValidRedirectUri(redirectUri)) {
            "redirectUri must be an https:// App Link, loopback http://, or safe RFC 8252 custom scheme without fragment"
        }
        require(isSecureOrLoopbackUrl(apiBase)) {
            "apiBase must use https:// (or loopback http:// for local testing)"
        }
        require(isSecureOrLoopbackUrl(sheetBase)) {
            "sheetBase must use https:// (or loopback http:// for local testing)"
        }
        require(timeoutMs > 0) { "timeoutMs must be positive" }
        require(maxRetries >= 0) { "maxRetries must be non-negative" }
        require(pollIntervalMs > 0) { "pollIntervalMs must be positive" }
        require(deadlineMs > 0) { "deadlineMs must be positive" }
    }

    companion object {
        private val LOOPBACK_HOSTS = setOf("localhost", "127.0.0.1", "::1", "[::1]")
        private val BLOCKED_REDIRECT_SCHEMES = setOf("javascript", "data", "file", "intent", "about", "blob", "vbscript", "tel", "mailto", "sms")
        private val SCHEME_REGEX = Regex("^[a-z][a-z0-9+.-]*$")

        fun isSecureOrLoopbackUrl(raw: String): Boolean {
            val uri = runCatching { URI(raw.trim()) }.getOrNull() ?: return false
            if (uri.userInfo != null) return false
            val scheme = uri.scheme?.lowercase() ?: return false
            val host = uri.host?.lowercase() ?: return false
            if (host.isEmpty()) return false
            return scheme == "https" || (scheme == "http" && host in LOOPBACK_HOSTS)
        }

        fun isValidRedirectUri(raw: String): Boolean {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || '#' in trimmed) return false
            val uri = runCatching { URI(trimmed) }.getOrNull() ?: return false
            if (uri.userInfo != null || uri.fragment != null) return false
            val scheme = uri.scheme?.lowercase() ?: return false
            if (scheme == "https" || scheme == "http") return isSecureOrLoopbackUrl(trimmed)
            return scheme !in BLOCKED_REDIRECT_SCHEMES && SCHEME_REGEX.matches(scheme)
        }
    }
}

/** What your backend sends to `POST /v1/oauth/token` with the secret key. */
data class TiswaVerifyResult(
    val code: String,
    val codeVerifier: String,
    val redirectUri: String,
    val state: String,
    val requestId: String,
)

/** Verified university membership role returned by Verify with tiswa. */
enum class TiswaMemberRole(val wireValue: String) {
    STUDENT("student"),
    FACULTY("faculty"),
    STAFF("staff"),
    HIGH_SCHOOL("high_school");

    companion object {
        fun fromWire(raw: String?): TiswaMemberRole? = entries.firstOrNull { it.wireValue == raw?.trim()?.lowercase() }
    }
}

sealed class TiswaVerifyException(message: String) : Exception(message) {
    /** The shopper closed the sheet or said not now. Carry on at full price. */
    class Cancelled : TiswaVerifyException("cancelled")
    /** Not eligible for this offer. */
    class NotEligible : TiswaVerifyException("not_eligible")
    /** The check's 10 minutes ran out. */
    class Expired : TiswaVerifyException("expired")
    /** A return whose state is not this check's. */
    class StateMismatch : TiswaVerifyException("state_mismatch")
    /** tiswa sent the shopper back but the return never reached [TiswaVerify.handle]. Start a new check. */
    class ReturnNotReceived : TiswaVerifyException("return_not_received")
    /** The app link tiswa answered with is not a tiswa address; nothing was opened. */
    class UnsafeLink : TiswaVerifyException("unsafe_link")
    /** An unexpected HTTP 3xx redirect was refused so keys and secrets never leak. */
    class RedirectRefused : TiswaVerifyException("redirect_refused")
    class Api(
        val status: Int,
        val code: String,
        message: String,
        val requestId: String? = null,
        val retryAfterSeconds: Long? = null,
    ) : TiswaVerifyException(message.ifEmpty { code })
    class InvalidResponse : TiswaVerifyException("invalid_response")
}

/** A started check. */
data class TiswaVerifyCheck(
    val requestId: String,
    /** `https://tiswa.app/v/#r=<id>`: opens the tiswa app when it is installed. */
    val appLink: String,
    val pkce: TiswaPkce,
    val state: String,
    val browserSecret: String,
    val nonce: String?,
    val redirectUri: String,
    val expiresAt: String? = null,
    val env: String? = null,
) {
    /** The hosted web sheet for phones without the tiswa app.
     *  Carries `#s=<browserSecret>` in the URL fragment so the sheet can hand back to [redirectUri]. */
    fun sheetUrl(base: String, lang: String? = null): String {
        require(TiswaVerifyConfig.isSecureOrLoopbackUrl(base)) {
            "sheetBase must use https:// (or loopback http:// for local testing)"
        }
        require(TiswaVerifyClient.REQUEST_ID.matches(requestId)) { "Invalid requestId" }
        val langQuery = if (lang?.lowercase() == "ar") "?lang=ar" else ""
        val encodedSecret = URLEncoder.encode(browserSecret, "UTF-8").replace("+", "%20")
        return "${base.trimEnd('/')}/r/$requestId$langQuery#s=$encodedSecret"
    }

    internal fun result(code: String) = TiswaVerifyResult(code, pkce.verifier, redirectUri, state, requestId)
}

sealed class TiswaVerifyPoll {
    data object Waiting : TiswaVerifyPoll()
    data class RateLimited(val retryAfterMs: Long) : TiswaVerifyPoll()
    data class Code(val code: String) : TiswaVerifyPoll()
    /** Approved, and the code already went out through the return URL. */
    data object Returning : TiswaVerifyPoll()
    data class Failed(val error: TiswaVerifyException) : TiswaVerifyPoll()
}

data class TiswaHttpResponse(
    val status: Int,
    val body: String,
    val headers: Map<String, String> = emptyMap(),
)

/** The network half (no UI): start the check, poll it, or build OAuth 2.0 / OIDC authorize URLs. */
class TiswaVerifyClient internal constructor(
    val config: TiswaVerifyConfig,
    private val sendRich: (url: String, headers: Map<String, String>, body: String) -> TiswaHttpResponse,
    @Suppress("UNUSED_PARAMETER") marker: Unit,
) {
    constructor(
        config: TiswaVerifyConfig,
        send: (url: String, headers: Map<String, String>, body: String) -> Pair<Int, String> = { url, headers, body ->
            val res = httpPostWithHeaders(url, headers, body, config.timeoutMs)
            res.status to res.body
        },
    ) : this(
        config = config,
        sendRich = { url, headers, body ->
            val (status, text) = send(url, headers, body)
            TiswaHttpResponse(status, text)
        },
        marker = Unit,
    )

    internal constructor(config: TiswaVerifyConfig) : this(
        config = config,
        sendRich = { url, headers, body -> httpPostWithHeaders(url, headers, body, config.timeoutMs) },
        marker = Unit,
    )

    /** `POST /authorize/start` with surface `app_link`, the app redirect and a PKCE challenge.
     *  Retries transient 5xx / 429 / network errors up to `config.maxRetries` reusing one `Idempotency-Key`. */
    fun start(nonce: String? = null): TiswaVerifyCheck {
        val pkce = TiswaPkce.generate()
        val state = TiswaPkce.randomToken(16)
        val secret = TiswaPkce.randomToken(32)
        val idempotencyKey = UUID.randomUUID().toString()
        val body = JSONObject()
            .put("program", config.program).put("surface", "app_link").put("redirect_uri", config.redirectUri)
            .put("code_challenge", pkce.challenge).put("code_challenge_method", "S256")
            .put("state", state).put("browser_secret", secret)
        if (nonce != null) body.put("nonce", nonce)

        var attempt = 0
        while (true) {
            try {
                val reply = post("authorize/start", body, idempotencyKey = idempotencyKey)
                val id = reply.optString("request_id").takeIf { REQUEST_ID.matches(it) } ?: throw TiswaVerifyException.InvalidResponse()
                val link = reply.optString("app_link").ifEmpty { throw TiswaVerifyException.InvalidResponse() }
                // Only a tiswa https address is ever opened (audit 2026-11-26, H10).
                if (!isTiswaLink(link)) throw TiswaVerifyException.UnsafeLink()
                return TiswaVerifyCheck(
                    requestId = id,
                    appLink = link,
                    pkce = pkce,
                    state = state,
                    browserSecret = secret,
                    nonce = nonce,
                    redirectUri = config.redirectUri,
                    expiresAt = reply.optString("expires_at").ifEmpty { null },
                    env = reply.optString("env").ifEmpty { null },
                )
            } catch (err: TiswaVerifyException.Api) {
                val retryable = err.status == 429 || err.status >= 500 || (err.status == 409 && err.retryAfterSeconds != null)
                if (!retryable || attempt >= config.maxRetries) throw err
                val waitMs = err.retryAfterSeconds?.let { (it * 1_000L).coerceIn(0L, 5_000L) } ?: (250L shl attempt).coerceAtMost(2_000L)
                if (waitMs > 0L) Thread.sleep(waitMs)
                attempt++
            } catch (err: IOException) {
                if (attempt >= config.maxRetries) throw err
                Thread.sleep((250L shl attempt).coerceAtMost(2_000L))
                attempt++
            }
        }
    }

    /** `POST /authorize/{id}/result` (no Idempotency-Key sent on read-only polls). */
    fun poll(check: TiswaVerifyCheck): TiswaVerifyPoll {
        require(REQUEST_ID.matches(check.requestId)) { "Invalid requestId" }
        val reply = try {
            post(
                "authorize/${check.requestId}/result",
                JSONObject().put("browser_secret", check.browserSecret),
                idempotencyKey = null,
            )
        } catch (err: TiswaVerifyException.Api) {
            if (err.status == 429) {
                val waitMs = ((err.retryAfterSeconds ?: 2L) * 1_000L).coerceIn(500L, 30_000L)
                return TiswaVerifyPoll.RateLimited(waitMs)
            }
            throw err
        }
        return when (reply.optString("status")) {
            "open" -> TiswaVerifyPoll.Waiting
            "approved" -> {
                val code = reply.optString("code").takeIf { it.startsWith("vc_") }
                // A code is this check's only when it carries this check's state, as on the return URL.
                if (code != null && reply.optString("state") != check.state) TiswaVerifyPoll.Failed(TiswaVerifyException.StateMismatch())
                else code?.let { TiswaVerifyPoll.Code(it) } ?: TiswaVerifyPoll.Returning
            }
            "declined" -> TiswaVerifyPoll.Failed(TiswaVerifyException.NotEligible())
            "expired" -> TiswaVerifyPoll.Failed(TiswaVerifyException.Expired())
            else -> throw TiswaVerifyException.InvalidResponse()
        }
    }

    private fun post(path: String, body: JSONObject, idempotencyKey: String? = null): JSONObject {
        val headers = mutableMapOf(
            "Content-Type" to "application/json",
            "Accept" to "application/json",
            "User-Agent" to "tiswa-verify-kotlin/$TISWA_VERIFY_KOTLIN_VERSION",
            "Tiswa-Publishable-Key" to config.publishableKey,
        )
        // A start sent twice (a flaky network, a retry) opens one check, not two (audit 2026-11-26, H10).
        if (idempotencyKey != null) headers["Idempotency-Key"] = idempotencyKey
        val targetUrl = "${config.apiBase.trimEnd('/')}/$path"
        require(TiswaVerifyConfig.isSecureOrLoopbackUrl(targetUrl)) {
            "apiBase must use https:// (or loopback http:// for local testing)"
        }
        val response = sendRich(targetUrl, headers, body.toString())
        if (response.status in 300..399) {
            throw TiswaVerifyException.RedirectRefused()
        }
        val json = runCatching { JSONObject(response.body) }.getOrElse { JSONObject() }
        if (response.status !in 200..299) {
            val error = json.optJSONObject("error")
            val requestId = error?.optString("request_id")?.ifEmpty { null }
                ?: response.headers["tiswa-request-id"]
            val retryAfter = parseRetryAfterSeconds(response.status, response.headers)
            val fallbackCode = if (response.status == 429) "rate_limited" else "http_${response.status}"
            throw TiswaVerifyException.Api(
                status = response.status,
                code = error?.optString("code")?.ifEmpty { null } ?: fallbackCode,
                message = error?.optString("message") ?: "",
                requestId = requestId,
                retryAfterSeconds = retryAfter,
            )
        }
        return json
    }

    companion object {
        internal val REQUEST_ID = Regex("^[A-Za-z0-9_-]{1,64}$")

        /** Builds a standard OAuth 2.0 / OIDC Authorization Code + PKCE S256 URL on `https://verify.tiswa.app/authorize`. */
        fun buildAuthorizeUrl(
            clientId: String,
            redirectUri: String,
            codeChallenge: String,
            state: String? = null,
            nonce: String? = null,
            program: String? = null,
            scope: String = "openid verify:student",
            env: String? = null,
            lang: String? = null,
            sheetBase: String = "https://verify.tiswa.app",
        ): String {
            val cid = clientId.trim()
            val chal = codeChallenge.trim()
            require(cid.isNotEmpty()) { "clientId must not be blank" }
            require(TiswaPkce.CHALLENGE_REGEX.matches(chal)) { "codeChallenge must be 43..128 base64url characters" }
            require(TiswaVerifyConfig.isValidRedirectUri(redirectUri)) { "redirectUri is invalid" }
            require(TiswaVerifyConfig.isSecureOrLoopbackUrl(sheetBase)) { "sheetBase must use https://" }
            val params = linkedMapOf(
                "client_id" to cid,
                "redirect_uri" to redirectUri.trim(),
                "response_type" to "code",
                "code_challenge" to chal,
                "code_challenge_method" to "S256",
                "scope" to (scope.trim().ifEmpty { "openid verify:student" }),
            )
            if (!state.isNullOrEmpty()) params["state"] = state
            if (!nonce.isNullOrEmpty()) params["nonce"] = nonce
            if (!program.isNullOrEmpty()) params["program"] = program
            if (env == "test" || env == "live") params["env"] = env
            if (lang == "ar" || lang == "en") params["lang"] = lang
            val query = params.entries.joinToString("&") { (k, v) ->
                "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
            }
            return "${sheetBase.trimEnd('/')}/authorize?$query"
        }

        /** `https://tiswa.app/…` or `https://<name>.tiswa.app/…` only. */
        fun isTiswaLink(link: String): Boolean {
            val uri = runCatching { URI(link) }.getOrNull() ?: return false
            val host = uri.host?.lowercase() ?: return false
            return uri.scheme.equals("https", ignoreCase = true) && uri.userInfo == null &&
                (host == "tiswa.app" || host.endsWith(".tiswa.app"))
        }

        private fun parseRetryAfterSeconds(status: Int, headers: Map<String, String>): Long? {
            val raw = headers["retry-after"] ?: (if (status == 429) headers["ratelimit-reset"] else null)
            return raw?.trim()?.toLongOrNull()?.takeIf { it >= 0L }
        }

        internal fun httpPostWithHeaders(url: String, headers: Map<String, String>, body: String, timeoutMs: Int = 3_000): TiswaHttpResponse {
            require(TiswaVerifyConfig.isSecureOrLoopbackUrl(url)) {
                "tiswa API requests require https:// (or loopback http:// for local testing)"
            }
            val connection = URL(url).openConnection() as HttpURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.requestMethod = "POST"
                connection.connectTimeout = timeoutMs
                connection.readTimeout = timeoutMs
                connection.doOutput = true
                headers.forEach(connection::setRequestProperty)
                connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
                val status = connection.responseCode
                val stream = if (status in 200..299) connection.inputStream else connection.errorStream
                val resHeaders = buildMap<String, String> {
                    connection.headerFields.forEach { (k, v) ->
                        if (k != null && !v.isNullOrEmpty()) put(k.lowercase(), v.first())
                    }
                }
                return TiswaHttpResponse(status, stream?.bufferedReader()?.use { it.readText() } ?: "", resHeaders)
            } finally {
                connection.disconnect()
            }
        }

        internal fun httpPost(url: String, headers: Map<String, String>, body: String): Pair<Int, String> {
            val res = httpPostWithHeaders(url, headers, body)
            return res.status to res.body
        }
    }
}

/** Reads the URL tiswa sends the shopper back with: `<redirect>?code=vc_…&state=…`
 *  (or `?error=access_denied&state=…` from the web sheet). */
object TiswaVerifyReturn {
    /** Null when the URL is not for this redirect at all (leave it to the rest of your app). */
    fun parse(url: String, check: TiswaVerifyCheck): Result<TiswaVerifyResult>? {
        if (!matches(url, check.redirectUri)) return null
        val query = queryAll(url)
        for (key in listOf("state", "code", "error")) {
            if ((query[key]?.size ?: 0) > 1) return Result.failure(TiswaVerifyException.InvalidResponse())
        }
        val state = query["state"]?.firstOrNull()
        if (state != check.state) return Result.failure(TiswaVerifyException.StateMismatch())
        query["error"]?.firstOrNull()?.let { error ->
            val desc = query["error_description"]?.firstOrNull() ?: ""
            return Result.failure(if (error == "access_denied") TiswaVerifyException.Cancelled() else TiswaVerifyException.Api(0, error, desc))
        }
        val code = query["code"]?.firstOrNull()?.takeIf { it.startsWith("vc_") } ?: return Result.failure(TiswaVerifyException.InvalidResponse())
        return Result.success(check.result(code))
    }

    /** Same scheme, host, port and path as the registered redirect; its own query is allowed. */
    fun matches(url: String, redirect: String): Boolean {
        val a = runCatching { URI(stripQueryAndFragment(url)) }.getOrNull() ?: return false
        val b = runCatching { URI(stripQueryAndFragment(redirect)) }.getOrNull() ?: return false
        return a.scheme.equals(b.scheme, ignoreCase = true) && (a.host ?: "").equals(b.host ?: "", ignoreCase = true) &&
            a.port == b.port && (a.rawPath ?: "") == (b.rawPath ?: "")
    }

    private fun stripQueryAndFragment(url: String): String {
        val q = url.indexOf('?')
        val h = url.indexOf('#')
        val cut = listOf(q, h).filter { it >= 0 }.minOrNull()
        return if (cut == null) url else url.substring(0, cut)
    }

    private fun queryAll(url: String): Map<String, List<String>> {
        val q = url.indexOf('?')
        if (q < 0) return emptyMap()
        val after = url.substring(q + 1)
        val h = after.indexOf('#')
        val raw = if (h < 0) after else after.substring(0, h)
        if (raw.isEmpty()) return emptyMap()
        val out = linkedMapOf<String, MutableList<String>>()
        for (pair in raw.split('&')) {
            if (pair.isEmpty()) continue
            val i = pair.indexOf('=')
            val key = decode(if (i < 0) pair else pair.substring(0, i))
            val value = decode(if (i < 0) "" else pair.substring(i + 1))
            out.getOrPut(key) { mutableListOf() }.add(value)
        }
        return out
    }

    private fun decode(text: String): String = try {
        URLDecoder.decode(text, "UTF-8")
    } catch (_: IllegalArgumentException) {
        ""
    }
}
