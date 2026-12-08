// The SDK against a running server (scripts/sdk_e2e_server.py), through its default
// transport: the sandbox test keys, then a live license through update, download, seats and
// revocation. Shared by EndToEndTest (JVM) and the Android tests, whose emulator reaches the
// same address through `adb reverse`. `dir` holds the client's own files.
package signet.license

import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val SERVER = "http://127.0.0.1:5191"
private const val BASE = "$SERVER/t/demo"

private fun http(url: String, method: String = "GET", bearer: String? = null): Pair<Int, String> {
    val c = URL(url).openConnection() as HttpURLConnection
    c.requestMethod = method
    if (bearer != null) c.setRequestProperty("Authorization", "Bearer $bearer")
    val status = c.responseCode
    val body = (if (status >= 400) c.errorStream else c.inputStream)?.use { String(it.readBytes()) } ?: ""
    return status to body
}

private fun refused(status: Int, words: String = "", block: () -> Unit) {
    val e = assertFailsWith<LicenseException> { block() }
    assertEquals(status, e.status, e.message)
    assertTrue(e.message!!.contains(words), e.message)
}

/** The server's console session and the license's id come from its ids.json. */
internal fun endToEnd(dir: File, consoleToken: String, licenseId: Int) {
    val keys = Json.obj(Json.parse(http("$BASE/kit/keys.json").second))!!
    val sandboxKey = Json.obj(keys["sandbox"])!!["hex"] as String
    val liveKey = Json.obj(keys["live"])!!["hex"] as String
    val machine = Instance.machine(File(dir, "kotlin-client/install-id"), "Test laptop")
    fun client(url: String, key: String, inst: Instance, st: LicenseStorage) = LicenseClient(url, "cli-tool", key, inst, st)
    val sandbox = "$BASE/sandbox"

    // sandbox
    val sbStore = MemoryStorage()
    val sb = client(sandbox, sandboxKey, machine, sbStore)
    val claims = sb.activate("TEST-VALID")
    assertEquals("pro", claims.plan)
    assertEquals(listOf("export", "pro"), claims.entitlements.sorted())
    assertEquals(machine.id, claims.instance)
    assertEquals(LicenseState.ACTIVE, sb.status().state)
    assertTrue(sb.hasEntitlement("export"))
    assertEquals(Recheck.REPLACE, sb.revalidate())
    val sandboxToken = sbStore.get()!!.token
    sb.deactivate()
    assertEquals(LicenseState.NONE, sb.status().state)
    assertNull(sb.activate("TEST-LIFETIME").exp)
    refused(409, "3 of 3") { sb.activate("TEST-SEATS-FULL") }
    refused(403, "expired") { sb.activate("TEST-EXPIRED") }
    refused(503, "having trouble") { sb.activate("TEST-SERVER-DOWN") }
    refused(404, "Unknown license key") { sb.activate("NOPE") }
    val revoked = client(sandbox, sandboxKey, machine, MemoryStorage(StoredLicense("TEST-REVOKED", "x", 0, 0)))
    assertEquals(Recheck.DROP, revoked.revalidate())
    assertEquals(LicenseState.NONE, revoked.status().state)
    val downStore = MemoryStorage(StoredLicense("TEST-SERVER-DOWN", "x", 0, 0))
    assertEquals(Recheck.KEEP, client(sandbox, sandboxKey, machine, downStore).revalidate())
    assertEquals("TEST-SERVER-DOWN", downStore.get()!!.key)
    assertNotEquals(sandboxKey, liveKey)

    // live
    val file = FileStorage(File(dir, "kotlin-client/license.json"))
    val live = client(BASE, liveKey, machine, file)
    assertEquals("pro", live.activate("DEMO-SDK-0001").plan)
    assertEquals(LicenseState.ACTIVE, live.status().state)
    val swapped = client(BASE, liveKey, machine, MemoryStorage(StoredLicense("K", sandboxToken, 0, 0)))
    assertEquals(Reason.SIGNATURE, swapped.status().reason, "a sandbox token never unlocks live")
    assertEquals("DEMO-SDK-0001", Json.obj(Json.parse(file.file.readText()))!!["key"])
    assertEquals(Recheck.REPLACE, live.revalidate())
    assertEquals(Recheck.NOT_DUE, live.revalidateIfDue(5))

    val u = live.checkForUpdate("1.0.0")!!
    assertEquals("1.2.0", u.latest)
    assertTrue(u.downloadUrl.startsWith("$BASE/v1/download/"))
    assertEquals("zip bytes 1.2.0", http(u.downloadUrl).second)
    val w = live.checkForUpdate("1.0.0", target = "windows-x86_64")!!
    assertEquals("sig-abc", w.signature)
    assertEquals("msi bytes 1.2.0", http(w.downloadUrl).second)
    assertNull(live.checkForUpdate("1.2.0"), "up to date: nothing offered")

    fun seat(c: Char) = client(BASE, liveKey, Instance("machine", c.toString().repeat(64)), MemoryStorage())
    val other = seat('a')
    val third = seat('b')
    other.activate("DEMO-SDK-0001")
    refused(409) { third.activate("DEMO-SDK-0001") }
    other.deactivate()
    assertEquals("pro", third.activate("DEMO-SDK-0001").plan, "freeing a seat lets another machine in")

    val (status, _) = http("$SERVER/admin/api/licenses/$licenseId/revoke", "POST", consoleToken)
    assertEquals(200, status, "revoked in the console")
    assertEquals(Recheck.DROP, live.revalidate())
    assertEquals(LicenseState.NONE, live.status().state)
    assertFalse(file.file.exists(), "and the file is gone")
    refused(403, "revoked") { live.activate("DEMO-SDK-0001") }
}
