package app.sinon.focars.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BridgeLogicTest {
  @Test fun onlyTheAppOriginIsAllowed() {
    assertTrue(BridgeLogic.originAllowed("http://tauri.localhost/"))
    assertTrue(BridgeLogic.originAllowed("https://tauri.localhost/index.html#/p/scan"))
    assertFalse(BridgeLogic.originAllowed("https://evil.example/"))
    assertFalse(BridgeLogic.originAllowed("http://tauri.localhost.evil.example/"))
    assertFalse(BridgeLogic.originAllowed("http://tauri.localhost:8080/"))
    assertFalse(BridgeLogic.originAllowed("http://user@tauri.localhost/"))
    assertFalse(BridgeLogic.originAllowed("about:blank"))
    assertFalse(BridgeLogic.originAllowed("file:///android_asset/index.html"))
    assertFalse(BridgeLogic.originAllowed(null))
  }

  @Test fun messagesParseWithTheirArity() {
    assertEquals(BridgeLogic.Call("setBars", listOf("1", "#101418")), BridgeLogic.parse("setBars|1|#101418"))
    assertEquals(BridgeLogic.Call("setLang", listOf("uk")), BridgeLogic.parse("setLang|uk"))
    assertEquals(BridgeLogic.Call("ready", emptyList()), BridgeLogic.parse("ready"))
    assertNull(BridgeLogic.parse("ready|x"))
    assertNull(BridgeLogic.parse("setBars|1"))
    assertNull(BridgeLogic.parse("exec|rm"))
    assertNull(BridgeLogic.parse(""))
  }
}
