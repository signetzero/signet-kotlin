// The end-to-end flow (src/shared/kotlin/EndToEnd.kt) on the JVM. Skipped unless SIGNET_E2E
// names the data folder of a running scripts/sdk_e2e_server.py.
package signet.license

import java.io.File
import kotlin.test.Test
import org.junit.jupiter.api.Assumptions.assumeTrue

class EndToEndTest {
    @Test
    fun againstARunningServer() {
        val dir = System.getenv("SIGNET_E2E")
        assumeTrue(dir != null && File(dir, "ids.json").exists(), "Set SIGNET_E2E to the data folder of scripts/sdk_e2e_server.py")
        val ids = Json.obj(Json.parse(File(dir, "ids.json").readText()))!!
        endToEnd(File(dir), ids["console_token"] as String, (ids["license_id"] as Double).toInt())
    }
}
