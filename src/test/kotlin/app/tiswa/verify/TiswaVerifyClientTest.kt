package app.tiswa.verify

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class TiswaVerifyClientTest {
    private val config = TiswaVerifyConfig("tsw_pk_test_x", "prg_1", "shopexample://tiswa/return", apiBase = "https://api.example.test/v1")
    private fun check() = TiswaVerifyCheck("9b1c", "https://tiswa.app/v/#r=9b1c", TiswaPkce.generate(), "st 1&x", "b".repeat(43), null,
        "shopexample://tiswa/return")

    @Test fun pkceMatchesRfc7636AppendixB() {
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", TiswaPkce("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").challenge)
        val fresh = TiswaPkce.generate()
        assertEquals(43, fresh.verifier.length)
        assertTrue(fresh.challenge.matches(Regex("^[A-Za-z0-9_-]{43}$")))
    }

    @Test fun startSendsAnAppCheckWithPkceAndSheetUrlIncludesFragmentSecret() {
        var sentUrl = ""; var headers = emptyMap<String, String>(); var sent = JSONObject()
        val client = TiswaVerifyClient(config) { url, h, body ->
            sentUrl = url; headers = h; sent = JSONObject(body)
            200 to """{"request_id":"9b1c","env":"test","expires_at":"2027-01-01T00:00:00Z","app_link":"https://tiswa.app/v/#r=9b1c"}"""
        }
        val check = client.start(nonce = "cart_1")
        assertEquals("https://api.example.test/v1/authorize/start", sentUrl)
        assertEquals("tsw_pk_test_x", headers["Tiswa-Publishable-Key"])
        assertEquals("application/json", headers["Accept"])
        assertEquals("tiswa-verify-kotlin/$TISWA_VERIFY_KOTLIN_VERSION", headers["User-Agent"])
        assertEquals("app_link", sent.getString("surface"))
        assertEquals("shopexample://tiswa/return", sent.getString("redirect_uri"))
        assertEquals(check.pkce.challenge, sent.getString("code_challenge"))
        assertEquals("S256", sent.getString("code_challenge_method"))
        assertEquals(check.state, sent.getString("state"))
        assertEquals("cart_1", sent.getString("nonce"))
        assertFalse("the verifier never leaves the app", sent.has("code_verifier"))
        assertEquals("test", check.env)
        assertEquals("2027-01-01T00:00:00Z", check.expiresAt)
        assertEquals("https://verify.tiswa.app/r/9b1c#s=${check.browserSecret}", check.sheetUrl(config.sheetBase))
        assertEquals("https://verify.tiswa.app/r/9b1c?lang=ar#s=${check.browserSecret}", check.sheetUrl(config.sheetBase, lang = "ar"))
    }

    @Test fun startRetriesTransient5xxWithSameIdempotencyKey() {
        val seenKeys = mutableListOf<String>()
        var calls = 0
        val client = TiswaVerifyClient(config, sendRich = { _, h, _ ->
            seenKeys += (h["Idempotency-Key"] ?: "")
            calls++
            if (calls == 1) TiswaHttpResponse(503, """{"error":{"code":"internal_error"}}""", mapOf("retry-after" to "0"))
            else TiswaHttpResponse(200, """{"request_id":"9b1c","env":"test","app_link":"https://tiswa.app/v/#r=9b1c"}""")
        }, marker = Unit)
        val check = client.start()
        assertEquals("9b1c", check.requestId)
        assertEquals(2, seenKeys.size)
        assertEquals(seenKeys[0], seenKeys[1])
    }

    @Test fun apiErrorsCarryCodeRequestIdAndRefuseRedirects() {
        val client = TiswaVerifyClient(config, sendRich = { _, _, _ ->
            TiswaHttpResponse(400, """{"error":{"code":"invalid_redirect_uri","message":"Register it first."}}""", mapOf("tiswa-request-id" to "req_abc"))
        }, marker = Unit)
        try {
            client.start(); fail("should throw")
        } catch (e: TiswaVerifyException.Api) {
            assertEquals(400, e.status)
            assertEquals("invalid_redirect_uri", e.code)
            assertEquals("req_abc", e.requestId)
        }

        val redirectClient = TiswaVerifyClient(config) { _, _, _ -> 302 to "" }
        try {
            redirectClient.start(); fail("should throw RedirectRefused")
        } catch (_: TiswaVerifyException.RedirectRefused) {}
    }

    @Test fun pollOmitsIdempotencyKeyHandles429AndStates() {
        val answers = ArrayDeque(listOf(
            TiswaHttpResponse(200, """{"status":"open"}"""),
            TiswaHttpResponse(429, """{"error":{"code":"rate_limited"}}""", mapOf("ratelimit-reset" to "4")),
            TiswaHttpResponse(200, """{"status":"approved","code_already_issued":true}"""),
            TiswaHttpResponse(200, """{"status":"approved","code":"vc_ab","state":"st 1&x"}"""),
            TiswaHttpResponse(200, """{"status":"declined"}"""),
            TiswaHttpResponse(200, """{"status":"expired"}"""),
            TiswaHttpResponse(200, """{"status":"approved","code":"vc_cd","state":"someone else"}"""),
        ))
        val client = TiswaVerifyClient(config, sendRich = { url, h, _ ->
            assertTrue(url.endsWith("/authorize/9b1c/result"))
            assertNull("result polls must not send Idempotency-Key", h["Idempotency-Key"])
            answers.removeFirst()
        }, marker = Unit)
        val c = check()
        assertEquals(TiswaVerifyPoll.Waiting, client.poll(c))
        assertEquals(TiswaVerifyPoll.RateLimited(4_000L), client.poll(c))
        assertEquals(TiswaVerifyPoll.Returning, client.poll(c))
        assertEquals(TiswaVerifyPoll.Code("vc_ab"), client.poll(c))
        assertTrue((client.poll(c) as TiswaVerifyPoll.Failed).error is TiswaVerifyException.NotEligible)
        assertTrue((client.poll(c) as TiswaVerifyPoll.Failed).error is TiswaVerifyException.Expired)
        assertTrue((client.poll(c) as TiswaVerifyPoll.Failed).error is TiswaVerifyException.StateMismatch)
    }

    @Test fun buildAuthorizeUrlBuildsStandardOAuthPkceUrl() {
        val pkce = TiswaPkce.generate()
        val url = TiswaVerifyClient.buildAuthorizeUrl(
            clientId = "cli_0123456789abcdef01234567",
            redirectUri = "shopexample://tiswa/return",
            codeChallenge = pkce.challenge,
            state = "st_1",
            nonce = "cart_1",
            program = "prg_1",
            lang = "ar",
        )
        assertTrue(url.startsWith("https://verify.tiswa.app/authorize?"))
        assertTrue(url.contains("client_id=cli_0123456789abcdef01234567"))
        assertTrue(url.contains("code_challenge_method=S256"))
        assertTrue(url.contains("scope=openid+verify%3Astudent"))
        assertTrue(url.contains("lang=ar"))
        try {
            TiswaVerifyClient.buildAuthorizeUrl("cli_1", "intent://evil", pkce.challenge)
            fail("Expected IllegalArgumentException for intent:// redirect")
        } catch (_: IllegalArgumentException) {}
    }

    @Test fun onlyTiswaLinksAreOpened() {
        assertTrue(TiswaVerifyClient.isTiswaLink("https://tiswa.app/v/#r=9b1c"))
        assertTrue(TiswaVerifyClient.isTiswaLink("https://verify.tiswa.app/r/9b1c"))
        for (bad in listOf("http://tiswa.app/v/", "https://tiswa.app.evil.sa/v/", "intent://x#Intent;end", "https://evil@tiswa.app/", "javascript:alert(1)")) {
            assertFalse(bad, TiswaVerifyClient.isTiswaLink(bad))
        }
        val client = TiswaVerifyClient(config) { _, _, _ -> 200 to """{"request_id":"9b1c","app_link":"https://evil.example/x"}""" }
        try { client.start(); fail("should throw") } catch (_: TiswaVerifyException.UnsafeLink) {}
    }

    @Test fun startUsesValidUuidIdempotencyKey() {
        var headers = emptyMap<String, String>()
        val client = TiswaVerifyClient(config) { _, h, _ -> headers = h; 200 to """{"request_id":"9b1c","app_link":"https://tiswa.app/v/#r=9b1c"}""" }
        val check = client.start()
        val key = headers["Idempotency-Key"] ?: ""
        assertTrue("Idempotency-Key must be a UUID v4, got $key",
            key.matches(Regex("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")))
        assertFalse("Idempotency-Key must not reuse base64url state", key == check.state)
    }

    @Test fun httpPostDoesNotFollowRedirects() {
        val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
        var targetHits = 0
        server.createContext("/v1/authorize/start") { ex ->
            ex.responseHeaders.add("Location", "http://127.0.0.1:${server.address.port}/redirected")
            ex.sendResponseHeaders(302, -1)
            ex.close()
        }
        server.createContext("/redirected") { ex ->
            targetHits++
            ex.sendResponseHeaders(200, -1)
            ex.close()
        }
        server.start()
        try {
            val (status, _) = TiswaVerifyClient.httpPost(
                "http://127.0.0.1:${server.address.port}/v1/authorize/start",
                mapOf("Tiswa-Publishable-Key" to "tsw_pk_test_x"),
                "{}",
            )
            assertEquals(302, status)
            assertEquals(0, targetHits)
        } finally {
            server.stop(0)
        }
    }

    @Test fun aBrokenEscapeDoesNotCrash() {
        val c = check()
        assertTrue(TiswaVerifyReturn.parse("shopexample://tiswa/return?code=vc_1&state=%ZZ", c)!!.exceptionOrNull() is TiswaVerifyException.StateMismatch)
    }

    @Test fun returnUrlParsingRejectsDuplicatesAndMismatches() {
        val c = check()
        val ok = TiswaVerifyReturn.parse("shopexample://tiswa/return?code=vc_0a1b&state=st%201%26x", c)!!.getOrThrow()
        assertEquals(TiswaVerifyResult("vc_0a1b", c.pkce.verifier, "shopexample://tiswa/return", "st 1&x", "9b1c"), ok)
        assertTrue(TiswaVerifyReturn.parse("shopexample://tiswa/return?code=vc_1&state=other", c)!!.exceptionOrNull() is TiswaVerifyException.StateMismatch)
        assertTrue(TiswaVerifyReturn.parse("shopexample://tiswa/return?code=vc_1&code=vc_2&state=st%201%26x", c)!!.exceptionOrNull() is TiswaVerifyException.InvalidResponse)
        assertTrue(TiswaVerifyReturn.parse("shopexample://tiswa/return?code=vc_1&state=st%201%26x&state=other", c)!!.exceptionOrNull() is TiswaVerifyException.InvalidResponse)
        assertTrue(TiswaVerifyReturn.parse("shopexample://tiswa/return?error=access_denied&state=st%201%26x", c)!!.exceptionOrNull() is TiswaVerifyException.Cancelled)
        assertTrue(TiswaVerifyReturn.parse("shopexample://tiswa/return?code=nope&state=st%201%26x", c)!!.exceptionOrNull() is TiswaVerifyException.InvalidResponse)
        assertNull("another deep link is not ours", TiswaVerifyReturn.parse("shopexample://orders/12?code=vc_1", c))
        assertNull(TiswaVerifyReturn.parse("otherapp://tiswa/return?code=vc_1", c))
        val link = "https://shop.example.sa/tiswa/app-callback?from=tiswa"
        assertTrue(TiswaVerifyReturn.matches("https://SHOP.example.sa/tiswa/app-callback?from=tiswa&code=vc_1", link))
        assertFalse(TiswaVerifyReturn.matches("https://shop.example.sa/tiswa/other?code=vc_1", link))
    }

    @Test fun handleRoutesOnlyMatchingReturns() {
        assertFalse(TiswaVerify.handle(null as String?))
        assertFalse("no check is running", TiswaVerify.handle("shopexample://tiswa/return?code=vc_1&state=s"))
    }

    @Test fun configEnforcesHttpsRejectsSecretKeyBadRedirectTimingsAndValidatesPkceVerifier() {
        for (badKey in listOf("", "   ", "tsw_sk_test_123", "tsw_sk_live_abc")) {
            try {
                TiswaVerifyConfig(badKey, "prg_1", "shopexample://tiswa/return")
                fail("Expected IllegalArgumentException for key: $badKey")
            } catch (_: IllegalArgumentException) {}
        }
        for (badRedirect in listOf("http://evil.example/cb", "javascript:alert(1)", "intent://evil", "shopexample://cb#frag")) {
            try {
                TiswaVerifyConfig("tsw_pk_test_x", "prg_1", badRedirect)
                fail("Expected IllegalArgumentException for redirect: $badRedirect")
            } catch (_: IllegalArgumentException) {}
        }
        try { TiswaVerifyConfig("tsw_pk_test_x", "  ", "shopexample://tiswa/return"); fail() } catch (_: IllegalArgumentException) {}
        try { TiswaVerifyConfig("tsw_pk_test_x", "prg_1", "shopexample://tiswa/return", pollIntervalMs = 0); fail() } catch (_: IllegalArgumentException) {}
        try { TiswaVerifyConfig("tsw_pk_test_x", "prg_1", "shopexample://tiswa/return", timeoutMs = 0); fail() } catch (_: IllegalArgumentException) {}

        val loopback = TiswaVerifyConfig("tsw_pk_test_x", "prg_1", "shopexample://tiswa/return", apiBase = "http://127.0.0.1:4800/v1", sheetBase = "http://localhost:4800")
        val c = check()
        assertEquals("http://localhost:4800/r/9b1c#s=${c.browserSecret}", c.sheetUrl(loopback.sheetBase))

        for (badVerifier in listOf("short", "a".repeat(42), "a".repeat(129), "a".repeat(43) + "!", "a".repeat(43) + " ")) {
            try {
                TiswaPkce(badVerifier)
                fail("Expected IllegalArgumentException for verifier: $badVerifier")
            } catch (_: IllegalArgumentException) {}
        }
        assertEquals(128, TiswaPkce("aZ09._~-".repeat(16)).verifier.length)
    }
}
