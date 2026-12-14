package app.sinon.focars.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ChromeLogicTest {
  @Test fun concurrentRequestsKeepTheirOwnListeners() {
    val slots = ResultSlots<Boolean>("perm")
    val got = ArrayList<String>()
    val camera = slots.open { got += "camera=$it" }
    val chooser = slots.open { got += "chooser=$it" }
    assertTrue(camera != chooser)
    // The chooser answers first; the camera request is still waiting and gets its own answer.
    assertTrue(slots.deliver(chooser, false))
    assertTrue(slots.deliver(camera, true))
    assertEquals(listOf("chooser=false", "camera=true"), got)
    assertFalse(slots.deliver(camera, false))
    assertEquals(0, slots.pending())
  }

  @Test fun cancelAllAnswersEveryOpenSlotOnce() {
    val slots = ResultSlots<String>("act")
    val got = ArrayList<String?>()
    val a = slots.open { got += it }
    slots.open { got += it }
    slots.cancelAll()
    assertEquals(listOf<String?>(null, null), got)
    assertFalse(slots.deliver(a, "late"))
  }

  @Test fun onlyDeclaredPermissionsAreGrantable() {
    val res = listOf(ChromeLogic.RES_VIDEO, ChromeLogic.RES_MEDIA_ID, "custom.resource")
    assertEquals(listOf(ChromeLogic.RES_MEDIA_ID), ChromeLogic.grantable(res, emptySet()))
    assertEquals(listOf(ChromeLogic.RES_VIDEO, ChromeLogic.RES_MEDIA_ID), ChromeLogic.grantable(res, setOf("android.permission.CAMERA")))
    assertEquals(listOf("android.permission.CAMERA"), ChromeLogic.permissionsFor(listOf(ChromeLogic.RES_VIDEO)))
  }

  @Test fun chooserResultIsNullSafe() {
    assertNull(ChromeLogic.chooserResult<String>(false, listOf("a"), "b"))
    assertNull(ChromeLogic.chooserResult<String>(true, null, null))
    assertEquals(listOf("a", "c"), ChromeLogic.chooserResult(true, listOf("a", null, "c"), "b"))
    assertEquals(listOf("b"), ChromeLogic.chooserResult(true, emptyList(), "b"))
  }

  @Test fun mimeTypesMapExtensionsAndSkipUnknown() {
    val map = mapOf("pdf" to "application/pdf")
    assertEquals(listOf("application/pdf", "image/*"), ChromeLogic.mimeTypes(listOf(".PDF, image/*", null, ".zzz"), map::get))
    assertEquals(emptyList<String>(), ChromeLogic.mimeTypes(listOf(""), map::get))
  }
}
