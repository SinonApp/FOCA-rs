package app.sinon.focars.platform

import org.junit.Assert.assertEquals
import org.junit.Test

class ShareOutLogicTest {
  private fun names(parts: List<ShareOutLogic.Part>) = parts.map { it.srcName + ">" + it.outName + ">" + it.mime }

  @Test fun reportTravelsWithBothSidecars() {
    val have = setOf("r.html", "r.html.sha256", "r.html.sig.json")
    assertEquals(
      listOf("r.html>Report.html>text/html", "r.html.sha256>Report.html.sha256>text/plain",
        "r.html.sig.json>Report.html.sig.json>application/json"),
      names(ShareOutLogic.parts("r.html", "Report.html", "text/html") { it in have }),
    )
  }

  @Test fun onlyExistingSidecarsAreAdded() {
    val have = setOf("r.md", "r.md.sha256")
    assertEquals(
      listOf("r.md>r.md>text/markdown", "r.md.sha256>r.md.sha256>text/plain"),
      names(ShareOutLogic.parts("r.md", "r.md", "text/markdown") { it in have }),
    )
  }

  @Test fun fileWithoutSidecarsStaysSingle() {
    assertEquals(
      listOf("export.csv>export.csv>text/csv"),
      names(ShareOutLogic.parts("export.csv", "export.csv", "text/csv") { false }),
    )
  }

  @Test fun sidecarSharedAloneGetsNoSidecars() {
    assertEquals(1, ShareOutLogic.parts("r.html.sha256", "r.html.sha256", "text/plain") { true }.size)
    assertEquals(1, ShareOutLogic.parts("r.html.SIG.JSON", "r.html.sig.json", "application/json") { true }.size)
  }

  @Test fun commonMimeOfMixedFiles() {
    assertEquals("text/html", ShareOutLogic.commonMime(listOf("text/html", "TEXT/HTML; charset=utf-8")))
    assertEquals("text/*", ShareOutLogic.commonMime(listOf("text/html", "text/plain")))
    assertEquals("*/*", ShareOutLogic.commonMime(listOf("application/pdf", "text/plain", "application/json")))
    assertEquals("*/*", ShareOutLogic.commonMime(listOf("", "bogus")))
  }
}
