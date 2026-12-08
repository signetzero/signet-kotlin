// Every case in the kit's test vectors (src/shared/kotlin/Vectors.kt, shared with Android),
// then tokens signed here for the edges, then the client against a scripted transport, then
// the license file.
package signet.license

import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

@Suppress("UNCHECKED_CAST")
private fun Any?.asMap() = this as Map<String, Any?>

private val V = Json.parse(File("testdata/test-vectors.json").readText()).asMap()
private val KEY_HEX = V["public_key"].asMap()["hex"] as String
private val PRODUCT = V["expect"].asMap()["product"] as String
private val INSTANCE = V["expect"].asMap()["instance"] as String

private fun token(name: String) = (V["tokens"] as List<*>).map { it.asMap() }.first { it["name"] == name }["token"] as String

private fun b64(b: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(b)

/** Signs tokens with a fresh key, through Java's own Ed25519 (JDK 15+, tests only). */
private class Signer {
    private val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val hex: String = pair.public.encoded.let { Files.hex(it.copyOfRange(it.size - 32, it.size)) }

    fun sign(msg: ByteArray): ByteArray = Signature.getInstance("Ed25519").run {
        initSign(pair.private)
        update(msg)
        sign()
    }

    fun token(claims: String): String {
        val signed = b64("""{"alg":"EdDSA","typ":"JWT"}""".toByteArray()) + "." + b64(claims.toByteArray())
        return signed + "." + b64(sign(signed.toByteArray()))
    }
}

class VectorTests {
    @Test
    fun vectors() = checkVectors(File("testdata/test-vectors.json").readText())
}

class TokenTests {
    @Test
    fun ownTokens() {
        val s = Signer()
        val key = PublicKey.fromHex(s.hex)
        val now = System.currentTimeMillis() / 1000
        fun check(claims: String) = LicenseToken.verify(s.token(claims), key, "p", "m")
        val grace = check("""{"product":"p","instance":"m","expires_at":${now - 10},"exp":${now + 1000}}""")
        assertTrue(grace.isValid && grace.inGrace)
        val lifetime = check("""{"product":"p","instance":"m","expires_at":null,"entitlements":["a",1,"b"]}""")
        assertTrue(lifetime.isValid && !lifetime.inGrace && lifetime.claims!!.exp == null)
        assertEquals(listOf("a", "b"), lifetime.claims!!.entitlements)
        assertEquals(Reason.EXPIRED, check("""{"product":"p","instance":"m","exp":${now - 1}}""").reason)
        assertEquals(Reason.PRODUCT, check("""{"product":"q","instance":"m"}""").reason)
        assertEquals(Reason.MALFORMED, check("""[1,2]""").reason)
    }

    @Test
    fun agreesWithJavaAndRefusesAMalleableS() {
        val rnd = SecureRandom()
        for (i in 0 until 30) {
            val s = Signer()
            val key = PublicKey.fromHex(s.hex)
            val msg = ByteArray(i * 7).also { rnd.nextBytes(it) }
            val sig = s.sign(msg)
            assertTrue(Ed25519.verify(key, msg, sig), "valid $i")
            val bad = sig.copyOf().also { it[i % 64] = (it[i % 64].toInt() xor (1 shl (i % 8))).toByte() }
            assertFalse(Ed25519.verify(key, msg, bad), "altered signature $i")
            if (msg.isNotEmpty()) {
                val other = msg.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
                assertFalse(Ed25519.verify(key, other, sig), "altered message $i")
            }
            // S + L verifies on a lax implementation; the spec says refuse it.
            val sPlusL = BigInteger(1, sig.copyOfRange(32, 64).reversedArray()) + Ed25519.L
            val le = sPlusL.toByteArray().reversedArray().copyOf(32)
            assertFalse(Ed25519.verify(key, msg, sig.copyOfRange(0, 32) + le), "malleable S $i")
        }
    }

    @Test
    fun publicKeys() {
        assertFailsWith<IllegalArgumentException> { PublicKey.fromHex("abc") }
        assertFailsWith<IllegalArgumentException> { PublicKey.fromHex("z".repeat(64)) }
        assertEquals(KEY_HEX, Files.hex(PublicKey.fromHex(KEY_HEX.uppercase()).bytes))
    }

    @Test
    fun json() {
        assertEquals(mapOf("a" to listOf(1.0, true, null, "é\n")), Json.parse(""" {"a": [1, true, null, "é\n"]} """))
        for (bad in listOf("{", "[1,]", "{\"a\":1,}", "01", "1e400", "\"\u0001\"", "tru", "{} x", "[".repeat(70) + "]".repeat(70)))
            assertFailsWith<IllegalArgumentException>(bad) { Json.parse(bad) }
        assertEquals("\"q\\\"\\\\\\u000a\"", Json.str("q\"\\\n"))
    }
}

/** A transport that answers from a table: path -> (status, body); a null body is a network error. */
private class Script(vararg routes: Pair<String, Pair<Int, String?>>) : Transport {
    val routes = mutableMapOf(*routes)
    val calls = mutableListOf<Triple<String, String, String?>>()
    val headers = mutableListOf<Map<String, String>>()

    override fun send(method: String, url: String, json: String?, headers: Map<String, String>): HttpAnswer {
        calls.add(Triple(method, url, json))
        this.headers.add(headers)
        val path = url.removePrefix("https://api.example.com/t/acme").substringBefore('?')
        val (status, body) = routes[path] ?: (404 to """{"detail":"Not Found"}""")
        return HttpAnswer(status, body ?: throw IOException("network down"))
    }
}

class ClientTests {
    private fun client(script: Script, stored: StoredLicense? = null): Pair<LicenseClient, MemoryStorage> {
        val storage = MemoryStorage(stored)
        return LicenseClient("https://api.example.com/t/acme/", PRODUCT, KEY_HEX, Instance("machine", INSTANCE), storage,
            script) to storage
    }

    private fun stored(name: String, checkedAt: Long = 0, triedAt: Long = 0) = StoredLicense("TEST-VALID", token(name), checkedAt, triedAt)

    private val ok = """{"status":"ok","token":"${token("valid")}"}"""

    @Test
    fun activateAndStatus() {
        val script = Script("/v1/activate" to (200 to ok))
        val (c, s) = client(script)
        assertEquals(LicenseState.NONE, c.status().state)
        assertEquals("pro", c.activate(" TEST-VALID ").plan)
        assertEquals("https://api.example.com/t/acme/v1/activate", script.calls[0].second, "appended, not resolved")
        val sent = Json.parse(script.calls[0].third!!).asMap()
        assertEquals("TEST-VALID", sent["license_key"])
        assertEquals(mapOf("type" to "machine", "id" to INSTANCE), sent["instance"])
        assertEquals("TEST-VALID", s.get()!!.key)
        assertEquals(LicenseState.ACTIVE, c.status().state)
        assertTrue(c.hasEntitlement("pro") && !c.hasEntitlement("agency"))

        fun refused(status: Int, body: String?, words: String) {
            val (r, rs) = client(Script("/v1/activate" to (status to body)))
            val e = assertFailsWith<LicenseException> { r.activate("K") }
            assertTrue(e.message!!.contains(words), "$status: ${e.message}")
            assertNull(rs.get(), "nothing stored on $status")
        }
        refused(409, """{"detail":"Activation limit reached (3 of 3 seats in use)"}""", "3 of 3")
        refused(200, """{"status":"ok","token":"${token("tampered-signature")}"}""", "couldn't be verified")
        refused(200, null, "Couldn't reach")
        refused(500, """{"detail":"boom"}""", "having trouble")
        refused(429, "slow down", "Too many attempts")

        assertEquals(LicenseState.GRACE, client(Script(), stored("in-grace")).first.status().state)
        assertEquals(LicenseState.EXPIRED, client(Script(), stored("expired")).first.status().state)
        val wrong = client(Script(), stored("wrong-instance")).first.status()
        assertEquals(LicenseState.NONE, wrong.state)
        assertEquals(Reason.INSTANCE, wrong.reason)
    }

    @Test
    fun revalidate() {
        val (c, s) = client(Script("/v1/validate" to (200 to """{"status":"ok","token":"${token("lifetime")}"}""")), stored("valid"))
        assertEquals(Recheck.REPLACE, c.revalidate())
        assertEquals(token("lifetime"), s.get()!!.token)
        assertTrue(s.get()!!.checkedAt > 0)
        for ((status, body) in listOf(500 to "{}", 200 to null, 200 to "<html>portal</html>", 403 to """{"detail":"x"}""")) {
            val (k, ks) = client(Script("/v1/validate" to (status to body)), stored("valid"))
            assertEquals(Recheck.KEEP, k.revalidate(), "$status $body")
            assertEquals(token("valid"), ks.get()!!.token)
            assertTrue(ks.get()!!.triedAt > 0 && ks.get()!!.checkedAt == 0L, "the attempt is claimed")
        }
        for (body in listOf("""{"status":"revoked"}""", """{"status":"refunded"}""")) {
            val (d, ds) = client(Script("/v1/validate" to (200 to body)), stored("valid"))
            assertEquals(Recheck.DROP, d.revalidate())
            assertNull(ds.get())
        }
        val (d, ds) = client(Script("/v1/validate" to (404 to """{"detail":"Instance not activated"}""")), stored("valid"))
        assertEquals(Recheck.DROP, d.revalidate())
        assertNull(ds.get())
        assertEquals(Recheck.NONE, client(Script()).first.revalidate())
    }

    @Test
    fun revalidateIfDue() {
        val now = System.currentTimeMillis() / 1000
        val day = 86400L
        fun due(checkedAt: Long, triedAt: Long) =
            client(Script("/v1/validate" to (503 to "{}")), stored("valid", checkedAt, triedAt)).first.revalidateIfDue(5)
        assertEquals(Recheck.NOT_DUE, due(now - day, now - day))
        assertEquals(Recheck.KEEP, due(now - 6 * day, now - 6 * day))
        assertEquals(Recheck.NOT_DUE, due(now - 6 * day, now - 3600), "a failed attempt waits 6 hours")
        assertEquals(Recheck.KEEP, due(now - 6 * day, now - 7 * 3600))
    }

    @Test
    fun deactivate() {
        for ((status, body) in listOf(200 to """{"status":"ok"}""", 404 to """{"detail":"Instance not activated"}""")) {
            val (c, s) = client(Script("/v1/deactivate" to (status to body)), stored("valid"))
            c.deactivate()
            assertNull(s.get(), "cleared on $status")
        }
        val (offline, s) = client(Script("/v1/deactivate" to (200 to null)), stored("valid"))
        assertEquals(0, assertFailsWith<LicenseException> { offline.deactivate() }.status)
        assertEquals("TEST-VALID", s.get()!!.key, "kept, so the user can retry")
    }

    @Test
    fun updates() {
        fun release(extra: String = "") = """{"latest":"1.10.0","changelog":null,"download_url":"/v1/download/3?lic=1&exp=9&sig=x"$extra}"""
        val script = Script("/v1/update" to (200 to release()))
        val (c, _) = client(script, stored("valid"))
        val u = c.checkForUpdate("1.9.2")!!
        assertEquals("1.10.0", u.latest)
        assertEquals("https://api.example.com/t/acme/v1/download/3?lic=1&exp=9&sig=x", u.downloadUrl)
        assertEquals(u.downloadUrl, u.raw["download_url"])
        assertTrue(script.calls[0].second.endsWith("/v1/update?product=test-app&version=1.9.2&channel=stable"))
        assertTrue(!script.calls[0].second.contains("license_key"), "the key is not in the URL")
        assertEquals("TEST-VALID", script.headers[0]["X-License-Key"], "the key travels in a header")
        assertNull(c.checkForUpdate("1.10.0"), "up to date")
        assertNull(client(Script("/v1/update" to (404 to """{"detail":"No releases"}""")), stored("valid")).first.checkForUpdate("1.0"))
        val e = assertFailsWith<LicenseException> {
            client(Script("/v1/update" to (403 to """{"detail":"License expired"}""")), stored("valid")).first.checkForUpdate("1.0")
        }
        assertEquals("License expired", e.message)
        val win = Script("/v1/update" to (200 to release(""","signature":"sig-win"""")))
        assertEquals("sig-win", client(win, stored("valid")).first.checkForUpdate("1.0", target = "windows-x86_64")!!.signature)
        assertTrue(win.calls[0].second.endsWith("&target=windows-x86_64"))
        val cdn = Script("/v1/update" to (200 to """{"latest":"2.0.0","download_url":"HTTPS://cdn.example.com/f.zip"}"""))
        assertEquals("HTTPS://cdn.example.com/f.zip", client(cdn, stored("valid")).first.checkForUpdate("1.0")!!.downloadUrl)
        assertNull(client(Script()).first.checkForUpdate("1.0"), "no license, no update")
    }

    @Test
    fun setup() {
        val base = { url: String -> LicenseClient(url, "p", KEY_HEX, Instance("machine", "m"), MemoryStorage()) }
        assertFailsWith<IllegalArgumentException> { base("http://api.example.com/t/acme") }
        assertFailsWith<IllegalArgumentException> { base("not a url") }
        assertFailsWith<IllegalArgumentException> { base("ftp://localhost/") }
        base("http://127.0.0.1:5180/t/demo/sandbox")
        base("HTTP://LOCALHOST:8000")
        base("https://api.example.com/t/acme")
        assertFailsWith<IllegalArgumentException> {
            LicenseClient("https://a.example.com", "", KEY_HEX, Instance("machine", "m"), MemoryStorage())
        }
        assertEquals("shop.example.com", Instance.domain("https://www.Shop.example.com:8443/x").id)
        assertFailsWith<IllegalArgumentException> { Instance("site", "x") }
        assertFailsWith<IllegalArgumentException> { Instance.domain("https://") }
    }

    @Test
    fun versions() {
        for ((a, b, want) in listOf(
            Triple("1.10.0", "1.9.2", 1), Triple("1.2", "1.2.0", 0), Triple("v2.0.0", "2.0.0+build.7", 0),
            Triple("2.0.0-beta", "2.0.0", -1), Triple("2.0.0-alpha", "2.0.0-beta", -1), Triple("2.0.0-rc.2", "2.0.0-rc.10", -1),
            Triple("2.0.0", "1.99", 1), Triple(" 1.0.1 ", "1.0.0", 1), Triple("1.0.0-1", "1.0.0-a", -1),
        )) assertEquals(want, LicenseClient.compareVersions(a, b), "$a vs $b")
    }
}

class FileTests {
    @Test
    fun files() {
        val dir = File(System.getProperty("java.io.tmpdir"), "signet-kotlin-" + Files.hex(Files.random(6)))
        try {
            val m1 = Instance.machine(File(dir, "install-id"))
            assertTrue(m1.id.matches(Regex("[0-9a-f]{64}")))
            assertEquals(m1.id, Instance.machine(File(dir, "install-id")).id, "the same on the next run")
            val seed = File(dir, "install-id").readText()
            assertEquals(m1.id, Instance.fromSeed(seed).id, "SHA-256 of the seed")
            val sha = MessageDigest.getInstance("SHA-256").digest("ünï-1".toByteArray(Charsets.UTF_8))
            assertEquals(Files.hex(sha), Instance.fromSeed("ünï-1", "Phone").id, "UTF-8, as the other SDKs hash it")
            assertNotEquals(m1.id, Instance.machine(File(dir, "other-id")).id)

            val path = File(dir, "data/license.json")
            val fs = FileStorage(path)
            assertNull(fs.get())
            val s = StoredLicense("K", "T", 1, 2)
            fs.set(s)
            assertEquals("K", fs.get()!!.key)
            assertEquals(2L, fs.get()!!.triedAt)
            assertEquals(listOf("license.json"), path.parentFile.list()!!.toList(), "no temp files left")
            fs.set(StoredLicense("K2", "T", 1, 2))
            assertEquals("K2", fs.get()!!.key)
            // The other SDKs' file reads the same.
            path.writeText("""{"checked_at":1,"key":"K","token":"T","tried_at":2}""")
            assertEquals(2L, fs.get()!!.triedAt)
            for (damaged in listOf("{not json", "null", """{"key":"K"}""", """{"key":1,"token":"T"}""")) {
                path.writeText(damaged)
                assertNull(fs.get(), damaged)
            }
            fs.clear()
            fs.clear()
            assertNull(fs.get())
        } finally {
            dir.deleteRecursively()
        }
    }
}
