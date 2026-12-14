package app.sinon.focars.platform

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FgsLogicTest {
  @Test fun aRefusedStartIsRetriedOnce() {
    assertTrue(FgsLogic.retry(0))
    assertFalse(FgsLogic.retry(1))
  }

  @Test fun aLostServiceIsReclaimedOnlyWhileTheScanRunsAndTheAppIsVisible() {
    assertTrue(FgsLogic.reclaim(wanted = true, running = false, lost = true, visible = true))
    assertFalse(FgsLogic.reclaim(wanted = true, running = false, lost = true, visible = false))
    assertFalse(FgsLogic.reclaim(wanted = false, running = false, lost = true, visible = true))
    assertFalse(FgsLogic.reclaim(wanted = true, running = true, lost = true, visible = true))
    assertFalse(FgsLogic.reclaim(wanted = true, running = false, lost = false, visible = true))
  }
}
