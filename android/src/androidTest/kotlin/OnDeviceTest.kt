// The SDK on a device (ART, Android's own HttpURLConnection and BigInteger): the kit's test
// vectors, then the end-to-end flow against scripts/sdk_e2e_server.py, which the workflow
// makes reachable at 127.0.0.1:5191 with `adb reverse` and names through instrumentation
// arguments (consoleToken, licenseId from the server's ids.json).
package signet.license

import androidx.test.platform.app.InstrumentationRegistry
import kotlin.test.Test

class OnDeviceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()

    @Test
    fun vectors() = checkVectors(instrumentation.context.assets.open("test-vectors.json").use { String(it.readBytes(), Charsets.UTF_8) })

    // Fails rather than skips without the arguments, so a green run always means it ran.
    @Test
    fun endToEnd() {
        val args = InstrumentationRegistry.getArguments()
        val token = requireNotNull(args.getString("consoleToken")) { "Run by kotlin-android.yml, which passes the server's ids" }
        endToEnd(instrumentation.targetContext.filesDir, token, args.getString("licenseId")!!.toInt())
    }
}
