// Licensing for Kotlin and Java apps: Android apps, desktop apps (Compose, Swing, JavaFX),
// command-line tools and servers. Activate a key, check it offline whenever you like,
// re-check it in the background, free the seat, and find updates. Implements the client
// spec (<server>/kit/spec.md) exactly; the tests run every kit test vector.
//
// One file with no dependencies beyond the Kotlin standard library, using only Java APIs
// Android has had since API 21 (BigInteger, MessageDigest, HttpURLConnection, java.io; no
// java.time or java.nio.file), so it runs on Android 5+ and any JVM 8+. Neither has an
// Ed25519 check everywhere, so tokens are verified with a built-in one written to RFC 8032,
// and JSON is read with a small strict reader. Network calls block: on Android, call them
// off the main thread.
//
// Copyright (c) 2026 Signet. MIT License: https://opensource.org/license/mit
package signet.license

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.math.abs
import kotlin.math.sign

/** A refusal from the license server. [message] is a sentence written for the user: show it
 *  as is. [status] is the HTTP status, or 0 when the server couldn't be reached (or the
 *  license couldn't be stored). */
class LicenseException(val status: Int, message: String) : Exception(message)

/** The step that rejected a token, as the spec names them. */
enum class Reason { MALFORMED, ALGORITHM, SIGNATURE, EXPIRED, PRODUCT, INSTANCE }

/** What a verified token says. Times are Unix seconds. */
class Claims internal constructor(
    /** Every claim as signed, including any not listed here. */
    val raw: Map<String, Any?>,
) {
    val key: String = text("key")
    val product: String = text("product")
    val instance: String = text("instance")
    /** The plan's name, for display. */
    val plan: String = text("plan")
    /** The features this license unlocks: gate features on these. */
    val entitlements: List<String> = (raw["entitlements"] as? List<*>)?.filterIsInstance<String>() ?: emptyList()
    /** When the license expires, for display; null = lifetime. */
    val expiresAt: Long? = at("expires_at")
    /** When it stops working: [expiresAt] plus the grace period; null = never. */
    val exp: Long? = at("exp")
    val issuedAt: Long? = at("iat")

    private fun text(k: String) = raw[k] as? String ?: ""
    private fun at(k: String) = (raw[k] as? Double)?.takeIf { it.isFinite() && abs(it) < 9e15 }?.toLong()
}

/** The result of checking a token. [inGrace]: past expiresAt but before exp, so the license
 *  still works; show a renewal notice. */
class TokenResult internal constructor(
    /** Which step failed, or null when the token is valid. */
    val reason: Reason?,
    val claims: Claims?,
    val inGrace: Boolean,
) {
    val isValid: Boolean get() = reason == null
}

/** The license public key: raw Ed25519, written as the console's 64 hex characters. */
class PublicKey private constructor(internal val bytes: ByteArray, internal val point: Ed25519.Point) {
    companion object {
        @JvmStatic
        fun fromHex(hex: String): PublicKey {
            require(hex.length == 64 && hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                "The public key is 64 hex characters (raw Ed25519)"
            }
            val bytes = ByteArray(32) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
            val point = requireNotNull(Ed25519.decode(bytes, 0)) { "The public key is not a valid Ed25519 key" }
            return PublicKey(bytes, point)
        }
    }
}

object LicenseToken {
    /** Checks a license token in the order the spec gives. */
    @JvmStatic
    fun verify(token: String, publicKey: PublicKey, product: String, instance: String): TokenResult =
        verify(token, publicKey, product, instance, null, nowSeconds())

    // signed: a token already known to carry a good signature (the very same string), so
    // step 3 can be skipped; every other step still runs.
    internal fun verify(token: String, publicKey: PublicKey, product: String, instance: String, signed: String?,
                        now: Double): TokenResult {
        fun fail(r: Reason) = TokenResult(r, null, false)

        // 1. Three parts, or reject.
        val parts = token.split('.')
        if (parts.size != 3) return fail(Reason.MALFORMED)

        // 2. Only EdDSA: never "none" or HMAC (the algorithm-confusion attack).
        val header = jsonPart(parts[0]) ?: return fail(Reason.MALFORMED)
        if (header["alg"] != "EdDSA") return fail(Reason.ALGORITHM)

        // 3. The signature over the bytes as received, never re-encoded JSON. A non-canonical
        //    S is refused, so a signature can't be altered and still pass.
        val sig = b64url(parts[2])
        val known = signed != null && token == signed
        if (!known && (sig == null || sig.size != 64 ||
                    !Ed25519.verify(publicKey, (parts[0] + "." + parts[1]).toByteArray(Charsets.UTF_8), sig)))
            return fail(Reason.SIGNATURE)
        val claims = jsonPart(parts[1]) ?: return fail(Reason.MALFORMED)

        // 4. exp absent = lifetime; exp passed = the license is over.
        val exp = claims["exp"]
        if (exp is Double && now >= exp) return fail(Reason.EXPIRED)

        // 5. Signed for this product and this site or machine.
        if (claims["product"] != product) return fail(Reason.PRODUCT)
        if (claims["instance"] != instance) return fail(Reason.INSTANCE)

        val expiresAt = claims["expires_at"]
        return TokenResult(null, Claims(claims), expiresAt is Double && now > expiresAt)
    }

    /** base64url without padding, as JWS uses it. */
    internal fun b64url(s: String): ByteArray? {
        if (s.length % 4 == 1) return null
        val out = ByteArrayOutputStream(s.length * 3 / 4)
        var acc = 0
        var bits = 0
        for (c in s) {
            val v = when (c) {
                in 'A'..'Z' -> c - 'A'
                in 'a'..'z' -> c - 'a' + 26
                in '0'..'9' -> c - '0' + 52
                '-' -> 62
                '_' -> 63
                else -> return null
            }
            acc = (acc shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write(acc shr bits)
                acc = acc and ((1 shl bits) - 1)
            }
        }
        return out.toByteArray()
    }

    private fun jsonPart(part: String): Map<String, Any?>? {
        val raw = b64url(part) ?: return null
        return try {
            Json.obj(Json.parse(String(raw, Charsets.UTF_8)))
        } catch (e: IllegalArgumentException) {
            null
        }
    }
}

/** Ed25519 verification (RFC 8032, section 5.1.7), on BigInteger. */
internal object Ed25519 {
    class Point(val x: BigInteger, val y: BigInteger, val z: BigInteger, val t: BigInteger)

    private val TWO = BigInteger.valueOf(2)
    val P: BigInteger = BigInteger.ONE.shiftLeft(255) - BigInteger.valueOf(19)
    val L: BigInteger = BigInteger.ONE.shiftLeft(252) + BigInteger("27742317777372353535851937790883648493")
    private val D = mod(BigInteger.valueOf(-121665) * invert(BigInteger.valueOf(121666)))
    private val SQRT_M1 = TWO.modPow((P - BigInteger.ONE) / BigInteger.valueOf(4), P)
    private val GY = mod(BigInteger.valueOf(4) * invert(BigInteger.valueOf(5)))
    private val GX = recoverX(GY, 0)!!
    val G = Point(GX, GY, BigInteger.ONE, mod(GX * GY))

    private fun mod(a: BigInteger): BigInteger = a.mod(P) // never negative

    private fun invert(a: BigInteger): BigInteger = mod(a).modPow(P - TWO, P)

    fun add(a: Point, b: Point): Point {
        val x = mod((a.y - a.x) * (b.y - b.x))
        val y = mod((a.y + a.x) * (b.y + b.x))
        val c = mod(TWO * a.t * b.t * D)
        val d = mod(TWO * a.z * b.z)
        val e = y - x
        val f = d - c
        val g = d + c
        val h = y + x
        return Point(mod(e * f), mod(g * h), mod(f * g), mod(e * h))
    }

    fun mul(scalar: BigInteger, point: Point): Point {
        var s = scalar
        var pt = point
        var r = Point(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
        while (s.signum() > 0) {
            if (s.testBit(0)) r = add(r, pt)
            pt = add(pt, pt)
            s = s.shiftRight(1)
        }
        return r
    }

    private fun recoverX(y: BigInteger, sign: Int): BigInteger? {
        if (y >= P) return null // a non-canonical encoding
        val x2 = mod((y * y - BigInteger.ONE) * invert(D * y * y + BigInteger.ONE))
        if (x2.signum() == 0) return if (sign == 1) null else BigInteger.ZERO
        var x = x2.modPow((P + BigInteger.valueOf(3)) / BigInteger.valueOf(8), P)
        if (mod(x * x - x2).signum() != 0) x = mod(x * SQRT_M1)
        if (mod(x * x - x2).signum() != 0) return null
        return if ((if (x.testBit(0)) 1 else 0) != sign) P - x else x
    }

    private fun unsigned(littleEndian: ByteArray, offset: Int, count: Int): BigInteger =
        BigInteger(1, littleEndian.copyOfRange(offset, offset + count).reversedArray())

    fun decode(b: ByteArray, offset: Int): Point? {
        val n = unsigned(b, offset, 32)
        val y = n.clearBit(255)
        val x = recoverX(y, if (n.testBit(255)) 1 else 0) ?: return null
        return Point(x, y, BigInteger.ONE, mod(x * y))
    }

    fun verify(key: PublicKey, message: ByteArray, sig: ByteArray): Boolean {
        val r = decode(sig, 0)
        val s = unsigned(sig, 32, 32)
        if (r == null || s >= L) return false // S must be canonical: no malleable signatures
        val sha = MessageDigest.getInstance("SHA-512")
        sha.update(sig, 0, 32)
        sha.update(key.bytes)
        sha.update(message)
        val k = unsigned(sha.digest(), 0, 64).mod(L)
        val left = mul(s, G)
        val right = add(r, mul(k, key.point))
        return mod(left.x * right.z - right.x * left.z).signum() == 0 &&
            mod(left.y * right.z - right.y * left.z).signum() == 0
    }
}

/** A strict JSON reader (RFC 8259) to Map, List, String, Double, Boolean and null, and a
 *  string writer. Nesting is capped, so a hostile body can't exhaust the stack. Errors are
 *  IllegalArgumentException. */
internal object Json {
    fun parse(s: String): Any? {
        val p = Reader(s)
        p.space()
        val v = p.value(0)
        p.space()
        if (p.at != s.length) throw p.bad()
        return v
    }

    @Suppress("UNCHECKED_CAST")
    fun obj(v: Any?): Map<String, Any?>? = v as? Map<String, Any?>

    fun str(v: String): String {
        val sb = StringBuilder("\"")
        for (c in v) {
            when {
                c == '"' || c == '\\' -> sb.append('\\').append(c)
                c < ' ' -> sb.append("\\u00").append(Files.hex(byteArrayOf(c.code.toByte())))
                else -> sb.append(c)
            }
        }
        return sb.append('"').toString()
    }

    private class Reader(val s: String) {
        var at = 0

        fun bad() = IllegalArgumentException("Invalid JSON at $at")

        private fun peek() = if (at < s.length) s[at] else '\u0000'

        fun space() {
            while (at < s.length && (s[at] == ' ' || s[at] == '\t' || s[at] == '\n' || s[at] == '\r')) at++
        }

        fun value(depth: Int): Any? {
            if (depth > 64) throw bad()
            return when (peek()) {
                '{' -> obj(depth)
                '[' -> array(depth)
                '"' -> string()
                't' -> word("true", true)
                'f' -> word("false", false)
                'n' -> word("null", null)
                else -> number()
            }
        }

        private fun word(w: String, v: Any?): Any? {
            if (!s.startsWith(w, at)) throw bad()
            at += w.length
            return v
        }

        private fun obj(depth: Int): Map<String, Any?> {
            val m = LinkedHashMap<String, Any?>()
            at++
            space()
            if (peek() == '}') {
                at++
                return m
            }
            while (true) {
                space()
                if (peek() != '"') throw bad()
                val key = string()
                space()
                if (peek() != ':') throw bad()
                at++
                space()
                m[key] = value(depth + 1)
                space()
                when (peek()) {
                    ',' -> at++
                    '}' -> {
                        at++
                        return m
                    }
                    else -> throw bad()
                }
            }
        }

        private fun array(depth: Int): List<Any?> {
            val list = ArrayList<Any?>()
            at++
            space()
            if (peek() == ']') {
                at++
                return list
            }
            while (true) {
                space()
                list.add(value(depth + 1))
                space()
                when (peek()) {
                    ',' -> at++
                    ']' -> {
                        at++
                        return list
                    }
                    else -> throw bad()
                }
            }
        }

        private fun string(): String {
            at++
            val sb = StringBuilder()
            while (true) {
                if (at >= s.length) throw bad()
                val c = s[at++]
                if (c == '"') return sb.toString()
                if (c < ' ') throw bad()
                if (c != '\\') {
                    sb.append(c)
                    continue
                }
                if (at >= s.length) throw bad()
                when (s[at++]) {
                    '"' -> sb.append('"')
                    '\\' -> sb.append('\\')
                    '/' -> sb.append('/')
                    'b' -> sb.append('\b')
                    'f' -> sb.append('\u000c')
                    'n' -> sb.append('\n')
                    'r' -> sb.append('\r')
                    't' -> sb.append('\t')
                    'u' -> {
                        if (at + 4 > s.length) throw bad()
                        val hex = s.substring(at, at + 4)
                        if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) throw bad()
                        sb.append(hex.toInt(16).toChar())
                        at += 4
                    }
                    else -> throw bad()
                }
            }
        }

        private fun digits() {
            while (peek() in '0'..'9') at++
        }

        private fun number(): Double {
            val start = at
            if (peek() == '-') at++
            when (peek()) {
                '0' -> at++
                in '1'..'9' -> digits()
                else -> throw bad()
            }
            if (peek() == '.') {
                at++
                if (peek() !in '0'..'9') throw bad()
                digits()
            }
            if (peek() == 'e' || peek() == 'E') {
                at++
                if (peek() == '+' || peek() == '-') at++
                if (peek() !in '0'..'9') throw bad()
                digits()
            }
            val d = s.substring(start, at).toDouble()
            if (d.isInfinite()) throw bad() // 1e400
            return d
        }
    }
}

/** What is being licensed: a site ("domain") or an installed copy ("machine"). A domain is
 *  reduced to its bare host; a machine ID is used as is. */
class Instance @JvmOverloads constructor(
    type: String,
    id: String,
    /** Free text shown to the seller, such as "Office laptop". */
    val label: String? = null,
) {
    val type: String
    val id: String

    init {
        val normalized = when (type) {
            "domain" -> host(id)
            "machine" -> id.trim()
            else -> throw IllegalArgumentException("The instance type is \"domain\" or \"machine\"")
        }
        require(normalized.isNotEmpty()) { "The instance ID is empty" }
        this.type = type
        this.id = normalized
    }

    internal fun toJson(): String =
        "{\"type\":" + Json.str(type) + ",\"id\":" + Json.str(id) + (if (label == null) "" else ",\"label\":" + Json.str(label)) + "}"

    companion object {
        /** A site, from its URL or host: https://www.Shop.example.com/x becomes
         *  shop.example.com. Pass the URL your app is configured with, never a request's Host
         *  header (the visitor controls it). */
        @JvmStatic
        @JvmOverloads
        fun domain(urlOrHost: String, label: String? = null) = Instance("domain", urlOrHost, label)

        /** An installed copy: a random ID created on first run and kept in [idFile], sent as
         *  its SHA-256. No hostnames, MAC addresses or serials. Losing the file makes a new
         *  machine, so deactivate on uninstall or sign-out. */
        @JvmStatic
        @JvmOverloads
        fun machine(idFile: File, label: String? = null): Instance {
            var seed = try {
                idFile.readText(Charsets.UTF_8).trim()
            } catch (e: IOException) {
                ""
            }
            if (seed.isEmpty()) {
                seed = Files.hex(Files.random(16))
                Files.writePrivate(idFile, seed.toByteArray(Charsets.UTF_8))
            }
            return fromSeed(seed, label)
        }

        /** An installed copy from a stable ID you already have, sent only as its SHA-256. On
         *  Android, Settings.Secure.ANDROID_ID survives a reinstall (an app's files don't). */
        @JvmStatic
        @JvmOverloads
        fun fromSeed(seed: String, label: String? = null): Instance {
            require(seed.isNotBlank()) { "The seed is empty" }
            val sha = MessageDigest.getInstance("SHA-256").digest(seed.toByteArray(Charsets.UTF_8))
            return Instance("machine", Files.hex(sha), label)
        }

        /** The server's own normalization, so the token's instance always equals ours. */
        internal fun host(value: String): String {
            var d = value.trim().lowercase()
            for (prefix in listOf("https://", "http://", "www.")) if (d.startsWith(prefix)) d = d.substring(prefix.length)
            return d.split('/')[0].split(':')[0]
        }
    }
}

internal object Files {
    private val rng = SecureRandom()

    private const val DIGITS = "0123456789abcdef"

    fun hex(b: ByteArray): String = buildString {
        for (x in b) append(DIGITS[(x.toInt() shr 4) and 15]).append(DIGITS[x.toInt() and 15])
    }

    fun random(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }

    /** Writes to a temp file beside the target (owner-only where the system allows it), then
     *  renames it over the target, so a reader never sees half a write. ponytail: Windows
     *  can't rename over a file, so there the old one is deleted first (a crash in between
     *  loses the license; the next activation stores it again). */
    fun writePrivate(file: File, data: ByteArray) {
        val dir = file.absoluteFile.parentFile ?: File(".")
        if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) throw IOException("Can't create $dir")
        val tmp = File(dir, ".signet-" + hex(random(8)) + ".tmp")
        try {
            if (!tmp.createNewFile()) throw IOException("Can't create $tmp")
            tmp.setReadable(false, false)
            tmp.setReadable(true, true)
            tmp.setWritable(false, false)
            tmp.setWritable(true, true)
            FileOutputStream(tmp).use {
                it.write(data)
                it.fd.sync()
            }
            if (!tmp.renameTo(file) && !(file.delete() && tmp.renameTo(file))) throw IOException("Can't replace $file")
        } catch (e: IOException) {
            tmp.delete()
            throw e
        }
    }
}

/** What is kept between runs: the key, its latest verified token, and when it was last
 *  re-checked and last tried, in Unix seconds. Its JSON is the license file of the other
 *  Signet SDKs. */
class StoredLicense(val key: String, val token: String, val checkedAt: Long, val triedAt: Long) {
    fun toJson(): String =
        "{\"key\":" + Json.str(key) + ",\"token\":" + Json.str(token) + ",\"checked_at\":" + checkedAt +
            ",\"tried_at\":" + triedAt + "}"

    companion object {
        /** Null for anything that isn't a stored license: a damaged file reads as no license. */
        @JvmStatic
        fun fromJson(text: String): StoredLicense? {
            val parsed: Any? = try {
                Json.parse(text)
            } catch (e: IllegalArgumentException) {
                return null
            }
            val m = Json.obj(parsed) ?: return null
            val key = m["key"] as? String ?: return null
            val token = m["token"] as? String ?: return null
            return StoredLicense(key, token, time(m["checked_at"]), time(m["tried_at"]))
        }

        private fun time(v: Any?): Long = if (v is Double && abs(v) < 9e18) v.toLong() else 0
    }
}

/** Where the license is kept. Any class with these three methods works (a database row,
 *  EncryptedFile on Android); [StoredLicense.toJson] and [StoredLicense.fromJson] give the
 *  text to keep. It must be safe to call from several threads. */
interface LicenseStorage {
    /** Null when there is none. */
    fun get(): StoredLicense?

    @Throws(IOException::class)
    fun set(value: StoredLicense)

    @Throws(IOException::class)
    fun clear()
}

/** The license as JSON in one file. It holds the license key: keep it with the app's private
 *  data (Android: context.filesDir). */
class FileStorage(val file: File) : LicenseStorage {
    override fun get(): StoredLicense? = try {
        StoredLicense.fromJson(file.readText(Charsets.UTF_8))
    } catch (e: IOException) {
        null
    }

    override fun set(value: StoredLicense) = Files.writePrivate(file, value.toJson().toByteArray(Charsets.UTF_8))

    override fun clear() {
        if (file.exists() && !file.delete()) throw IOException("Can't delete $file")
    }
}

/** Keeps the license in memory only: for tests and one-off tools. */
class MemoryStorage @JvmOverloads constructor(@Volatile private var value: StoredLicense? = null) : LicenseStorage {
    override fun get(): StoredLicense? = value

    override fun set(value: StoredLicense) {
        this.value = value
    }

    override fun clear() {
        value = null
    }
}

/** The license as checked offline. GRACE still works: show a renewal notice. */
enum class LicenseState { ACTIVE, GRACE, EXPIRED, NONE }

class LicenseStatus internal constructor(
    val state: LicenseState,
    /** Set when the state is ACTIVE or GRACE. */
    val claims: Claims?,
    /** Why a stored token was refused. */
    val reason: Reason?,
)

/** What a re-check did. */
enum class Recheck {
    /** A verified token replaced the stored one (renewals and plan changes arrive this way). */
    REPLACE,
    /** The stored license was kept: no answer could be trusted (offline, an outage, a proxy or
     *  captive portal, a token that didn't verify). */
    KEEP,
    /** A definitive answer (revoked, refunded, deactivated elsewhere): the license was removed. */
    DROP,
    /** No license is stored. */
    NONE,
    /** From revalidateIfDue: not time yet. */
    NOT_DUE,
}

/** The newest release, offered when it is newer than the running version. */
class Update internal constructor(
    val latest: String,
    /** Absolute, and valid for 15 minutes: download right away. */
    val downloadUrl: String,
    val changelog: String?,
    /** A platform build's own update signature: yours to verify before installing. */
    val signature: String?,
    /** The whole answer, including metadata such as "mandatory". */
    val raw: Map<String, Any?>,
)

/** One HTTP answer: the status and the body text. */
class HttpAnswer(val status: Int, val body: String)

/** Sends one request with any extra [headers] (often empty); throws when there was no answer.
 *  Pass your own for a proxy or your own certificates. */
fun interface Transport {
    @Throws(IOException::class)
    fun send(method: String, url: String, json: String?, headers: Map<String, String>): HttpAnswer
}

/** HttpURLConnection, 10 second timeouts, no redirects (never down to http), answers capped
 *  at 1 MiB. */
internal object DefaultTransport : Transport {
    override fun send(method: String, url: String, json: String?, headers: Map<String, String>): HttpAnswer {
        val c = URL(url).openConnection() as HttpURLConnection
        try {
            c.instanceFollowRedirects = false
            c.connectTimeout = 10_000
            c.readTimeout = 10_000
            c.requestMethod = method
            c.setRequestProperty("Accept", "application/json")
            c.setRequestProperty("User-Agent", "signet-license-kotlin/" + LicenseClient.VERSION)
            for ((name, value) in headers) c.setRequestProperty(name, value)
            if (json != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                c.outputStream.use { it.write(json.toByteArray(Charsets.UTF_8)) }
            }
            val status = c.responseCode
            val stream: InputStream? = if (status >= 400) c.errorStream else c.inputStream
            return HttpAnswer(status, stream?.use { read(it) } ?: "")
        } finally {
            c.disconnect()
        }
    }

    private fun read(input: InputStream): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
            if (out.size() > 1 shl 20) throw IOException("The answer is too large")
        }
        return out.toString("UTF-8")
    }
}

/** Activates, checks, re-checks, deactivates and finds updates for one product on one site or
 *  machine. Safe to use from several threads. Every network call blocks.
 *
 *  @param serverUrl your account's server URL from the console, for example
 *    https://api.example.com/t/acme (append /sandbox while developing).
 *  @param product the product's ID.
 *  @param publicKey the live public key, 64 hex characters, written into your code. Never
 *    fetch it at runtime, and never read it from a file or setting the user can edit.
 *  @param instance what is licensed: [Instance.machine], [Instance.fromSeed] or [Instance.domain].
 *  @param storage where the license is kept: [FileStorage], or your own [LicenseStorage].
 *  @param transport optional: your own HTTP, for a proxy or your own certificates. */
class LicenseClient @JvmOverloads constructor(
    serverUrl: String,
    private val product: String,
    publicKey: String,
    val instance: Instance,
    val storage: LicenseStorage,
    private val transport: Transport = DefaultTransport,
) {
    private val baseUrl: String
    private val key: PublicKey

    // The last token that verified. Its signature (a few ms to check) isn't checked again, so
    // status() is cheap enough to call often; expiry, product and instance still are.
    @Volatile
    private var verified: String? = null

    init {
        val u = Regex("^(https?)://(?:[^/?#@]*@)?(\\[[^\\]]*]|[^/?#:]+)", RegexOption.IGNORE_CASE).find(serverUrl.trim())
        val scheme = u?.groupValues?.get(1)?.lowercase()
        val host = u?.groupValues?.get(2)?.lowercase()
        require(scheme == "https" || scheme == "http" && host in setOf("localhost", "127.0.0.1", "[::1]")) {
            "The server URL must use https (http is allowed for localhost only)"
        }
        require(product.isNotEmpty()) { "The product ID is empty" }
        key = PublicKey.fromHex(publicKey)
        // Appended to as given: resolving against the host would lose /t/<account>.
        baseUrl = serverUrl.trim().trimEnd('/')
    }

    /** Checks a token against this client's key, product and instance. */
    fun verify(token: String): TokenResult {
        val r = LicenseToken.verify(token, key, product, instance.id, verified, nowSeconds())
        if (r.isValid) verified = token
        return r
    }

    /** Activates this site or machine and stores the license. On refusal it throws a
     *  [LicenseException] with a sentence to show the user, and nothing is stored. */
    @JvmOverloads
    @Throws(LicenseException::class)
    fun activate(licenseKey: String, email: String? = null): Claims {
        val k = licenseKey.trim()
        val (status, body) = call("POST", "/v1/activate", payload(k, email))
        if (status != 200) throw refusal(status, body)
        val token = field(body, "token") ?: ""
        val v = verify(token)
        if (!v.isValid) throw LicenseException(200, "The server's answer couldn't be verified. Nothing was stored.")
        val t = now()
        try {
            storage.set(StoredLicense(k, token, t, t))
        } catch (e: IOException) {
            throw unsaved(e)
        } catch (e: SecurityException) {
            throw unsaved(e)
        }
        return v.claims!!
    }

    /** The stored license, checked offline. Call it as often as you like: no network. */
    fun status(): LicenseStatus {
        val s = storage.get() ?: return LicenseStatus(LicenseState.NONE, null, null)
        val v = verify(s.token)
        if (v.isValid) return LicenseStatus(if (v.inGrace) LicenseState.GRACE else LicenseState.ACTIVE, v.claims, null)
        return LicenseStatus(if (v.reason == Reason.EXPIRED) LicenseState.EXPIRED else LicenseState.NONE, null, v.reason)
    }

    /** Gates features on entitlements from a verified token, never on a flag the user can edit. */
    fun hasEntitlement(name: String): Boolean = status().claims?.entitlements?.contains(name) == true

    /** The background re-check: replaces the token, keeps it, or drops the license exactly as
     *  the spec's table says. Server trouble never removes a license. */
    fun revalidate(): Recheck {
        val s = storage.get() ?: return Recheck.NONE
        val t = now()
        // ponytail: storage errors here are ignored; the stored license stays as it was and the
        // next re-check tries again. Claim the attempt first, so callers arriving during a slow
        // check don't all repeat it.
        quietly { storage.set(StoredLicense(s.key, s.token, s.checkedAt, t)) }
        val (status, body) = call("POST", "/v1/validate", payload(s.key, null))
        val action = decideValidate(status, body) { verify(it).isValid }
        if (action == Recheck.REPLACE) quietly { storage.set(StoredLicense(s.key, field(body, "token")!!, t, t)) }
        else if (action == Recheck.DROP) quietly { storage.clear() }
        return action
    }

    /** For startup or a timer: re-checks once [everyDays] have passed since the last success
     *  (the spec asks for 3 to 7), and retries a failed attempt after 6 hours. Cheap when
     *  nothing is due. */
    @JvmOverloads
    fun revalidateIfDue(everyDays: Int = 5): Recheck {
        val s = storage.get() ?: return Recheck.NONE
        val now = now()
        if (now - s.checkedAt < everyDays * DAY || now - s.triedAt < RETRY) return Recheck.NOT_DUE
        return revalidate()
    }

    /** Frees this seat. The local license is removed when the server confirms (or says it
     *  wasn't active); on a network failure it throws and keeps the license, so the user can
     *  retry. */
    @Throws(LicenseException::class)
    fun deactivate() {
        val s = storage.get() ?: return
        val (status, body) = call("POST", "/v1/deactivate", payload(s.key, null))
        if (status != 200 && status != 404) throw refusal(status, body)
        try {
            storage.clear()
        } catch (e: IOException) {
            throw unsaved(e)
        }
    }

    /** The newest release when it is newer than [currentVersion], else null. Pass [target]
     *  (for example "android-arm64" or "windows-x86_64") for that platform's build and its
     *  signature. Throws a [LicenseException] when the license can't get updates (expired,
     *  revoked, refunded). */
    @JvmOverloads
    @Throws(LicenseException::class)
    fun checkForUpdate(currentVersion: String, channel: String = "stable", target: String? = null): Update? {
        val s = storage.get() ?: return null
        fun q(v: String) = URLEncoder.encode(v, "UTF-8")
        val query = "product=" + q(product) + "&version=" + q(currentVersion) +
            "&channel=" + q(channel) + (if (target == null) "" else "&target=" + q(target))
        val (status, body) = call("GET", "/v1/update?$query", null, mapOf("X-License-Key" to s.key))
        if (status == 404) return null // nothing published yet, or no build for this platform
        if (status != 200) throw refusal(status, body)
        val m = Json.obj(body)?.toMutableMap() ?: return null
        val latest = m["latest"] as? String ?: return null
        var link = m["download_url"] as? String ?: return null
        if (compareVersions(latest, currentVersion) <= 0) return null
        // Relative to the account URL: appended like every path here, never resolved against the host.
        if (!link.startsWith("https://", true) && !link.startsWith("http://", true)) link = baseUrl + link
        m["download_url"] = link
        return Update(latest, link, m["changelog"] as? String, m["signature"] as? String, m)
    }

    private fun payload(key: String, email: String?): String =
        "{\"license_key\":" + Json.str(key) + ",\"product\":" + Json.str(product) + ",\"instance\":" + instance.toJson() +
            (if (email.isNullOrEmpty()) "" else ",\"email\":" + Json.str(email)) + "}"

    /** The status (0 when there was no answer) and the body: parsed JSON, or the text when it
     *  wasn't JSON. */
    private fun call(method: String, path: String, json: String?, headers: Map<String, String> = emptyMap()): Pair<Int, Any?> {
        val answer = try {
            transport.send(method, baseUrl + path, json, headers)
        } catch (e: Exception) { // ponytail: any transport failure (offline, no INTERNET permission) is "no answer"
            return 0 to null
        }
        return try {
            answer.status to Json.parse(answer.body)
        } catch (e: IllegalArgumentException) {
            answer.status to answer.body
        }
    }

    private fun quietly(write: () -> Unit) {
        try {
            write()
        } catch (e: IOException) {
        } catch (e: SecurityException) {
        }
    }

    companion object {
        const val VERSION = "1.0.0"
        private const val DAY = 86400L
        private const val RETRY = 6 * 3600L // a failed re-check is retried after 6 hours

        // The only two 404 answers that mean "not licensed here" (spec, Re-checking).
        private val DROPPING = setOf("Instance not activated", "Unknown license key for this product")

        /** The spec's re-check table: status 0 is a network error, body the parsed JSON (a
         *  string when it wasn't JSON). Only definitive verdicts remove a license: an answer
         *  that can't be verified is no answer. */
        internal fun decideValidate(status: Int, body: Any?, verifies: (String) -> Boolean): Recheck {
            val m = Json.obj(body)
            if (status == 200 && m != null) {
                val s = m["status"] as? String
                if (s == "revoked" || s == "refunded") return Recheck.DROP
                val token = m["token"] as? String
                if (s == "ok" && token != null && verifies(token)) return Recheck.REPLACE
                return Recheck.KEEP
            }
            if (status == 404 && m != null && (m["detail"] as? String) in DROPPING) return Recheck.DROP
            return Recheck.KEEP
        }

        /** -1, 0 or 1. Numeric parts (1.10.0 > 1.9.2, 1.2 == 1.2.0), and a pre-release below
         *  its release (2.0.0-beta < 2.0.0). A leading v and build metadata (+...) are ignored. */
        @JvmStatic
        fun compareVersions(a: String, b: String): Int {
            val x = versionKey(a)
            val y = versionKey(b)
            val c = compareLists(x.numbers, y.numbers) { p, q -> p.compareTo(q) }
            if (c != 0) return c
            if (x.release != y.release) return if (x.release) 1 else -1
            // Numbers sort before text, as in semver.
            return compareLists(x.parts, y.parts) { p, q ->
                when {
                    p.text != null && q.text != null -> p.text.compareTo(q.text)
                    p.text != null -> 1
                    q.text != null -> -1
                    else -> p.number.compareTo(q.number)
                }
            }
        }

        private class Part(val text: String?, val number: ULong)

        private class VersionKey(val numbers: List<ULong>, val release: Boolean, val parts: List<Part>)

        private fun number(s: String): ULong = s.toULongOrNull() ?: ULong.MAX_VALUE

        private fun versionKey(version: String): VersionKey {
            val v = version.trim().trimStart('v', 'V').substringBefore('+')
            val dash = v.indexOf('-')
            val main = if (dash < 0) v else v.substring(0, dash)
            val pre = if (dash < 0) "" else v.substring(dash + 1)
            val numbers = main.split('.')
                .map { x -> if (x.isNotEmpty() && x.all { it in '0'..'9' }) number(x) else 0uL }
                .toMutableList()
            while (numbers.isNotEmpty() && numbers.last() == 0uL) numbers.removeAt(numbers.size - 1)
            val parts = ArrayList<Part>()
            var i = 0
            while (i < pre.length) {
                val isDigit = pre[i] in '0'..'9'
                var end = i + 1
                while (end < pre.length && (pre[end] in '0'..'9') == isDigit) end++
                val run = pre.substring(i, end)
                parts.add(if (isDigit) Part(null, number(run)) else Part(run, 0uL))
                i = end
            }
            return VersionKey(numbers, pre.isEmpty(), parts)
        }

        private fun <T> compareLists(a: List<T>, b: List<T>, compare: (T, T) -> Int): Int {
            for (i in 0 until minOf(a.size, b.size)) {
                val c = compare(a[i], b[i])
                if (c != 0) return c.sign
            }
            return a.size.compareTo(b.size).sign
        }

        private fun field(body: Any?, key: String): String? = Json.obj(body)?.get(key) as? String

        private fun now(): Long = System.currentTimeMillis() / 1000

        private fun refusal(status: Int, body: Any?): LicenseException {
            val detail = field(body, "detail")
            fun orElse(fallback: String) = if (detail.isNullOrEmpty()) fallback else detail
            if (status == 0) return LicenseException(0, "Couldn't reach the license server. Try again later.")
            if (status == 429) return LicenseException(429, orElse("Too many attempts. Wait a minute and try again."))
            if (status >= 500) return LicenseException(status, "The license server is having trouble. Try again later.")
            return LicenseException(status, orElse("The license server refused ($status)."))
        }

        private fun unsaved(e: Exception) = LicenseException(0, "The license file couldn't be written (${e.message}).")
    }
}

internal fun nowSeconds(): Double = System.currentTimeMillis() / 1000.0
