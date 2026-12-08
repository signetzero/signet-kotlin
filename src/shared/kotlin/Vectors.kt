// Every case in the kit's test vectors (testdata/test-vectors.json), as the spec requires of
// any client. Shared by the JVM tests (SignetLicenseTest) and the Android ones (android/), which
// read the file from the test APK's assets.
package signet.license

import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

@Suppress("UNCHECKED_CAST")
private fun Any?.asMap() = this as Map<String, Any?>

private val REASON = mapOf(
    "expired" to Reason.EXPIRED, "wrong-product" to Reason.PRODUCT, "wrong-instance" to Reason.INSTANCE,
    "tampered-claims" to Reason.SIGNATURE, "tampered-signature" to Reason.SIGNATURE, "wrong-key" to Reason.SIGNATURE,
    "alg-none" to Reason.ALGORITHM, "alg-hs256" to Reason.ALGORITHM, "malformed" to Reason.MALFORMED,
)

internal fun checkVectors(json: String) {
    val v = Json.parse(json).asMap()
    val key = PublicKey.fromHex(v["public_key"].asMap()["hex"] as String)
    val product = v["expect"].asMap()["product"] as String
    val instance = v["expect"].asMap()["instance"] as String
    val tokens = (v["tokens"] as List<*>).map { it.asMap() }
    fun verify(token: String) = LicenseToken.verify(token, key, product, instance)
    fun named(name: String) = verify(tokens.first { it["name"] == name }["token"] as String)

    for (c in tokens) {
        val name = c["name"] as String
        val r = verify(c["token"] as String)
        assertEquals(c["valid"], r.isValid, name)
        if (!r.isValid) assertEquals(REASON[name], r.reason, name)
    }
    assertTrue(named("in-grace").inGrace)
    val valid = named("valid").claims!!
    assertEquals("pro", valid.plan)
    assertEquals(listOf("pro"), valid.entitlements)
    assertNull(named("lifetime").claims!!.exp)

    for (c in (v["validate_responses"] as List<*>).map { it.asMap() }) {
        val status = (c["status_code"] as Double?)?.toInt() ?: 0
        val action = LicenseClient.decideValidate(status, c["body"]) { verify(it).isValid }
        assertEquals(Recheck.valueOf((c["action"] as String).uppercase()), action, c["name"] as String)
    }
}
